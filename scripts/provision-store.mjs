// provision-store — keep .provision/ in Doppler, so the private keys a
// provisioned thinker environment depends on outlive the checkout that made
// them. provision.sh runs it; call that instead.
//
//   node scripts/provision-store.mjs save <dev|stage> [--replace]
//   node scripts/provision-store.mjs restore <dev|stage>
//   node scripts/provision-store.mjs saved <dev|stage>
//
// Doppler project thinker-forestrie holds each environment in two configs:
//
//   dev, stg                        the deploy set deploy.yml reads. Doppler
//                                   syncs them to the GitHub environments
//                                   dev and stage.
//   dev_provision, stg_provision    every .provision/ file, one secret each,
//                                   and PROVISION_MANIFEST naming them. Not
//                                   synced: the root, authority and steward
//                                   keys never reach GitHub.
//
// A file is stored as PROVISION_<NAME>, NAME being its file name in upper
// snake case. .cbor and .cose files are binary: stored base64, with a _B64
// suffix. An empty file (a marker such as data-opened) is stored as "1",
// because Doppler holds no empty values.
//
// save refuses to overwrite another instance: when Doppler holds a different
// deployment.json, or a file this checkout lacks, it stops unless given
// --replace. It also refuses unless .provision/environment names the
// environment it saves to. restore writes only into an empty .provision/.
//
// saved prints the univocity address Doppler holds for the environment, or
// nothing when it holds none.
import { execFileSync } from 'node:child_process';
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PROVISION = join(ROOT, '.provision');
const PROJECT = 'thinker-forestrie';
const CONFIGS = { dev: 'dev_provision', stage: 'stg_provision' };
const MANIFEST = 'PROVISION_MANIFEST';
const DEPLOYMENT = 'PROVISION_DEPLOYMENT_JSON';
const ENVIRONMENT_MARKER = 'PROVISION_ENVIRONMENT';
const BINARY = /\.(cbor|cose)$/;

const [command, environment, ...flags] = process.argv.slice(2);
const config = CONFIGS[environment];
if (!config || !['save', 'restore', 'saved'].includes(command)) {
	die('usage: provision-store.mjs <save [--replace] | restore | saved> <dev|stage>', 2);
}

if (command === 'save') save(flags.includes('--replace'));
if (command === 'restore') restore();
if (command === 'saved') saved();

function save(replace) {
	const local = readLocal();
	if (!local.has(DEPLOYMENT))
		die('.provision/ has no deployment.json, so there is nothing to save');
	const marker = local.get(ENVIRONMENT_MARKER)?.value.trim();
	if (marker !== environment) {
		die(`.provision/environment says ${marker ?? 'nothing'}, not ${environment}: refusing to save`);
	}

	const stored = download();
	const storedManifest = stored[MANIFEST] ? JSON.parse(stored[MANIFEST]) : {};
	const stale = Object.keys(storedManifest).filter((name) => !local.has(name));
	if (!replace) {
		const theirs = stored[DEPLOYMENT];
		const ours = local.get(DEPLOYMENT).value;
		if (theirs !== undefined && theirs !== ours) {
			die(
				`Doppler ${PROJECT}/${config} holds instance ${address(theirs)}, not this ` +
					`checkout's ${address(ours)}. Pass --replace to overwrite it.`
			);
		}
		if (stale.length) {
			die(
				`Doppler ${PROJECT}/${config} holds ${stale.join(', ')}, which .provision/ ` +
					`lacks. Restore into a clean checkout, or pass --replace.`
			);
		}
	}

	const manifest = {};
	const values = {};
	for (const [name, { file, encoding, value }] of local) {
		manifest[name] = { file, encoding };
		values[name] = value;
	}
	values[MANIFEST] = JSON.stringify(manifest);
	upload(values);
	if (stale.length) doppler(['secrets', 'delete', ...stale, '--yes', '--silent']);
	console.error(`saved ${local.size} files to Doppler ${PROJECT}/${config}`);
}

function restore() {
	if (existsSync(PROVISION) && readdirSync(PROVISION).length) {
		die('.provision/ is not empty. Move it aside first; restore never merges.');
	}
	const stored = download();
	if (!stored[MANIFEST]) die(`Doppler ${PROJECT}/${config} holds no saved instance`);

	mkdirSync(PROVISION, { recursive: true });
	chmodSync(PROVISION, 0o700);
	const manifest = JSON.parse(stored[MANIFEST]);
	for (const [name, { file, encoding }] of Object.entries(manifest)) {
		if (file !== basename(file)) die(`manifest entry ${name} names a path, not a file: ${file}`);
		const value = stored[name];
		if (value === undefined)
			die(`Doppler ${PROJECT}/${config} lacks ${name}, which its manifest names`);
		writeFileSync(join(PROVISION, file), decode(value, encoding), { mode: 0o600 });
	}
	console.error(`restored ${Object.keys(manifest).length} files from Doppler ${PROJECT}/${config}`);
}

function saved() {
	const stored = download();
	if (stored[DEPLOYMENT] !== undefined) process.stdout.write(`${address(stored[DEPLOYMENT])}\n`);
}

// Every regular file in .provision/, keyed by its Doppler name.
function readLocal() {
	if (!existsSync(PROVISION)) die('there is no .provision/ to save');
	const files = new Map();
	for (const file of readdirSync(PROVISION).sort()) {
		const path = join(PROVISION, file);
		if (!statSync(path).isFile()) die(`.provision/${file} is not a file; save stores files only`);
		const name = secretName(file);
		if (files.has(name))
			die(`.provision/${file} and ${files.get(name).file} share the name ${name}`);
		files.set(name, { file, ...encode(file, readFileSync(path)) });
	}
	return files;
}

function secretName(file) {
	const stem = file.replace(/[^A-Za-z0-9]/g, '_').toUpperCase();
	return `PROVISION_${stem}${BINARY.test(file) ? '_B64' : ''}`;
}

function encode(file, bytes) {
	if (BINARY.test(file)) return { encoding: 'base64', value: bytes.toString('base64') };
	if (bytes.length === 0) return { encoding: 'empty', value: '1' };
	const text = bytes.toString('utf8');
	if (!Buffer.from(text, 'utf8').equals(bytes)) die(`.provision/${file} is not UTF-8 text`);
	// Doppler resolves ${project.config.NAME} references when it serves a
	// value, so a file holding one would not come back as it went in.
	if (text.includes('${'))
		die(`.provision/${file} contains "\${", which Doppler reads as a reference`);
	return { encoding: 'utf8', value: text };
}

function decode(value, encoding) {
	if (encoding === 'base64') return Buffer.from(value, 'base64');
	if (encoding === 'empty') return Buffer.alloc(0);
	return Buffer.from(value, 'utf8');
}

function address(deploymentJson) {
	return JSON.parse(deploymentJson).imutableUnivocity;
}

function download() {
	return JSON.parse(doppler(['secrets', 'download', '--no-file', '--format', 'json']));
}

// `doppler secrets upload` keeps every byte of a value, where `secrets set`
// on the command line cannot carry a PEM's newlines. It takes a file, so the
// values pass through a private temporary directory that is removed after.
function upload(values) {
	const dir = mkdtempSync(join(tmpdir(), 'provision-store-'));
	try {
		const file = join(dir, 'secrets.json');
		writeFileSync(file, JSON.stringify(values), { mode: 0o600 });
		doppler(['secrets', 'upload', file, '--silent']);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
}

// Output is captured, never echoed: upload prints the values it wrote.
function doppler(args) {
	try {
		return execFileSync('doppler', [...args, '--project', PROJECT, '--config', config], {
			encoding: 'utf8',
			stdio: ['ignore', 'pipe', 'pipe']
		});
	} catch (err) {
		die(
			`doppler ${args.slice(0, 2).join(' ')} failed: ${String(err.stderr || err.message).trim()}`,
			3
		);
	}
}

function die(message, code = 1) {
	console.error(`provision-store: ${message}`);
	process.exit(code);
}
