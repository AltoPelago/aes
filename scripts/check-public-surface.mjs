#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];
const requiredFiles = [
  'AUTHORITY.md',
  'CHANGELOG.md',
  'CODE_OF_CONDUCT.md',
  'CONTRIBUTING.md',
  'GOVERNANCE.md',
  'LICENSE',
  'README.md',
  'RELEASING.md',
  'SECURITY.md',
  'VERSIONING.md',
  '.github/CODEOWNERS',
  '.github/dependabot.yml',
  '.github/workflows/ci.yml',
  '.github/workflows/dependency-security.yml',
  '.github/workflows/repo-hygiene.yml',
  '.github/workflows/rust-publish.yml',
  'conformance/cts-claims.json',
];

for (const file of requiredFiles) {
  if (!existsSync(resolve(root, file))) errors.push(`missing public surface file: ${file}`);
}

const packageJson = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
if (packageJson.name !== '@altopelago/aes') errors.push('unexpected root package name');
if (packageJson.version !== '0.0.0') errors.push('root reference package version must remain 0.0.0');
if (packageJson.private !== true) errors.push('root reference package must remain private');
if (packageJson.publishConfig !== undefined) errors.push('root reference package must not define publishConfig');

const cargo = readFileSync(resolve(root, 'implementations/rust/Cargo.toml'), 'utf8');
if (!/^name = "altopelago-aes-telex"$/mu.test(cargo)) errors.push('unexpected Rust package name');
if (!/^publish = \["crates-io"\]$/mu.test(cargo)) errors.push('Rust package must publish only to crates.io');
const cargoVersion = cargo.match(/^version = "([^"]+)"$/mu)?.[1];
if (!cargoVersion || cargoVersion === '0.0.0') errors.push('Rust package must have a public SemVer version');

const claims = JSON.parse(readFileSync(resolve(root, 'conformance/cts-claims.json'), 'utf8'));
const rustClaimSets = claims.claim_sets?.filter((claimSet) => claimSet.implementation === 'aes-telex-rust-reference') ?? [];
if (rustClaimSets.length !== 1) errors.push('Expected exactly one Rust CTS claim set');
const [rustClaims] = rustClaimSets;
const historicalRoot = process.env.AES_HISTORICAL_PROVIDER_ROOT;
const requireHistorical = process.argv.includes('--require-historical-provider');
if (requireHistorical && !historicalRoot) {
  errors.push('Set AES_HISTORICAL_PROVIDER_ROOT to verify the historical CTS claims');
}
if (claims.source_revision === undefined) {
  if (historicalRoot || requireHistorical) {
    errors.push('CTS claims must name the historical source revision');
  } else if (rustClaims?.implementation_version !== cargoVersion) {
    errors.push('Rust CTS claim-set version must match the Rust package version');
  }
} else {
  const ci = readFileSync(resolve(root, '.github/workflows/ci.yml'), 'utf8');
  if (!/^[a-f0-9]{40}$/u.test(claims.source_revision)
      || !ci.includes(`ref: ${claims.source_revision}\n          path: historical-provider\n`)
      || !rustClaims?.implementation_version) {
    errors.push('Historical Rust CTS claims require an implementation version and the historical CI source pin');
  }
  if (historicalRoot) {
    const git = (args) => execFileSync('git', ['--no-replace-objects', '-C', historicalRoot, ...args], { encoding: 'utf8' });
    const historicalRevision = git(['rev-parse', 'HEAD']).trim();
    if (historicalRevision === claims.source_revision) {
      const historicalCargo = git(['show', `${historicalRevision}:implementations/rust/Cargo.toml`]);
      const historicalVersion = historicalCargo.match(/^version = "([^"]+)"$/mu)?.[1];
      if (!historicalVersion || rustClaims?.implementation_version !== historicalVersion) {
        errors.push('Historical Rust CTS claim-set version must match the pinned provider package version');
      }
    } else {
      errors.push('Historical CTS claims must identify the provider checkout used by CI');
    }
  }
}

const license = readFileSync(resolve(root, 'LICENSE'), 'utf8');
if (!license.includes('Copyright (c) 2026 AltoPelago')) {
  errors.push('LICENSE must identify AltoPelago as copyright holder');
}

if (errors.length > 0) {
  console.error(`Public surface check failed: ${errors.length} issue(s)`);
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

console.log('Public surface check passed; npm publication remains disabled and Rust publication is crates.io-only.');
