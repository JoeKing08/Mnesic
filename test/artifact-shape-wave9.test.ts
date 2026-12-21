/**
 * wave-9 signed v0.2 behavioral locks: artifact-shape explicitness = failure audibility.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { scanArtifacts } from '../src/profile/local-offline/replication.js';

test('P-FAM1: unclassified artifact in scan domain — loud warning fires AND artifact never carried (silence was the family disease)', () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'fam1-'));
  try {
    const spaceRoot = path.join(h, 'space');
    fs.mkdirSync(path.join(spaceRoot, 'mystery'), { recursive: true });
    fs.writeFileSync(path.join(spaceRoot, 'mystery', 'future-format.xyzzy'), 'bytes');
    // capture stderr
    const origWrite = process.stderr.write.bind(process.stderr);
    let captured = '';
    process.stderr.write = ((chunk: unknown): boolean => { captured += String(chunk); return true; }) as never;
    let arts;
    try {
      arts = scanArtifacts(spaceRoot);
    } finally {
      process.stderr.write = origWrite as never;
    }
    assert.ok(captured.includes('UNCLASSIFIED artifact never carried'), 'the warning surface must fire — behavior lock, not text lint');
    assert.ok(!captured.includes('state.sqlite'), 'engine-private storage is never-replicated by design, not a warning');
    assert.ok(!arts.some((a) => a.artifact_path.includes('xyzzy')), 'unclassified bytes never enter the pipe');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});

test('P-FAM2: state.sqlite in scan domain does NOT spam the warning surface (never-replicated bucket is a designed shape, not a defect)', () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'fam2-'));
  try {
    const spaceRoot = path.join(h, 'space');
    fs.mkdirSync(spaceRoot, { recursive: true });
    fs.writeFileSync(path.join(spaceRoot, 'state.sqlite'), 'db');
    fs.writeFileSync(path.join(spaceRoot, 'state.sqlite-wal'), 'wal');
    const origWrite = process.stderr.write.bind(process.stderr);
    let captured = '';
    process.stderr.write = ((chunk: unknown): boolean => { captured += String(chunk); return true; }) as never;
    try {
      scanArtifacts(spaceRoot);
    } finally {
      process.stderr.write = origWrite as never;
    }
    assert.ok(!captured.includes('UNCLASSIFIED'), 'never-replicated by design must not cry wolf — a warning that fires on health is noise training operators to ignore it');
  } finally {
    fs.rmSync(h, { recursive: true, force: true });
  }
});
