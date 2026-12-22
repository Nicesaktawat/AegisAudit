/**
 * App storage for AegisAudit.
 *
 * @forge/api v8 no longer exports `storage`. The supported client in this
 * install is `@forge/kvs`. Keys hold audit snapshots, the trigger feed, the
 * MCP trace, and a per-issue lock. None of these values include issue
 * descriptions or comment bodies. The public webtrigger is not given a
 * helper that reads them.
 */

import { kvs } from '@forge/kvs';

const FEED_KEY = 'aegis-trigger-feed';
const TRACE_KEY = 'aegis-mcp-trace';

function lockKey(issueKey) {
  return `aegis-lock-${issueKey}`;
}

function recordKey(issueKey) {
  return `aegis-record-${issueKey}`;
}

async function read(key, fallback) {
  try {
    const value = await kvs.get(key);
    return value == null ? fallback : value;
  } catch (error) {
    console.warn(`AegisAudit storage read failed for ${key}: ${error.message}`);
    return fallback;
  }
}

async function write(key, value) {
  try {
    await kvs.set(key, value);
    return true;
  } catch (error) {
    console.warn(`AegisAudit storage write failed for ${key}: ${error.message}`);
    return false;
  }
}

/**
 * Stop the product trigger from auditing the same new issue twice.
 * A finished lock is permanent for that key. A running lock is honored for
 * two minutes so a retry during the first invocation does not stack comments.
 */
export async function claimIssueAudit(issueKey) {
  const current = await read(lockKey(issueKey), null);
  const now = Date.now();
  if (current && current.state === 'done') {
    return { claimed: false, reason: 'already-audited' };
  }
  if (current && current.state === 'running' && now - Number(current.startedAt || 0) < 120000) {
    return { claimed: false, reason: 'in-progress' };
  }
  const saved = await write(lockKey(issueKey), { state: 'running', startedAt: now });
  if (!saved && current) {
    return { claimed: false, reason: 'storage-unavailable' };
  }
  return { claimed: true, reason: 'claimed' };
}

export async function completeIssueAudit(issueKey) {
  await write(lockKey(issueKey), { state: 'done', finishedAt: Date.now() });
}

export async function saveAuditRecord(record) {
  if (!record || !record.issueKey) {
    return;
  }
  await write(recordKey(record.issueKey), {
    issueKey: record.issueKey,
    summary: String(record.summary || '').slice(0, 180),
    domain: record.domain || 'soc2',
    domainLabel: record.domainLabel || 'SOC 2 Type II',
    threatId: record.threatId || null,
    cvssScore: record.cvssScore == null ? null : Number(record.cvssScore),
    cvssVector: record.cvssVector || null,
    nvd: record.nvd === 'LIVE' ? 'LIVE' : 'FALLBACK',
    owner: record.owner || null,
    ownerSource: record.ownerSource || null,
    reviewer: record.reviewer || null,
    reviewerSource: record.reviewerSource || null,
    plan: Array.isArray(record.plan) ? record.plan.slice(0, 4) : [],
    reportUrl: typeof record.reportUrl === 'string' ? record.reportUrl : null,
    updatedAt: record.updatedAt || new Date().toISOString()
  });
}

export async function readAuditRecord(issueKey) {
  return read(recordKey(issueKey), null);
}

export async function readAuditRecords(issueKeys) {
  const keys = (issueKeys || []).filter(Boolean);
  if (keys.length === 0) {
    return {};
  }
  try {
    const batch = await kvs.batchGet(keys.map((issueKey) => ({ key: recordKey(issueKey) })));
    const map = {};
    const rows = batch && Array.isArray(batch.successfulKeys) ? batch.successfulKeys : [];
    rows.forEach((row) => {
      if (row && row.value && row.value.issueKey) {
        map[row.value.issueKey] = row.value;
      }
    });
    return map;
  } catch (error) {
    console.warn(`AegisAudit batch record read failed: ${error.message}`);
    return {};
  }
}

export async function appendTriggerActivity(entry) {
  const stored = await read(FEED_KEY, { items: [] });
  const feed = stored && Array.isArray(stored.items) ? stored.items : [];
  const next = [{
    issueKey: entry.issueKey,
    action: String(entry.action || '').slice(0, 240),
    at: entry.at || new Date().toISOString()
  }, ...feed].slice(0, 20);
  await write(FEED_KEY, { items: next });
  return next;
}

export async function readTriggerFeed() {
  const stored = await read(FEED_KEY, { items: [] });
  return stored && Array.isArray(stored.items) ? stored.items : [];
}

/**
 * Last 10 public or in-app MCP tool calls. Arguments are reduced to a short
 * summary so a CVE id is visible and a pasted description is not stored.
 */
export async function appendMcpTrace(entry) {
  const stored = await read(TRACE_KEY, { items: [] });
  const trace = stored && Array.isArray(stored.items) ? stored.items : [];
  const next = [{
    tool: entry.tool,
    args: String(entry.args || '').slice(0, 120),
    source: entry.source === 'LIVE' ? 'LIVE' : 'FALLBACK',
    latencyMs: Number(entry.latencyMs) || 0,
    at: entry.at || new Date().toISOString(),
    channel: entry.channel || 'app'
  }, ...trace].slice(0, 10);
  await write(TRACE_KEY, { items: next });
  return next;
}

export async function readMcpTrace() {
  const stored = await read(TRACE_KEY, { items: [] });
  return stored && Array.isArray(stored.items) ? stored.items : [];
}
