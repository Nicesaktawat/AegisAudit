/**
 * Shared audit pipeline used by the Jira issue panel and by the Rovo actions.
 *
 * Product REST calls go through `product()` so Jira and Confluence apply
 * the current user's own permissions. The app does not need to re-implement
 * that authorization check. Teamwork Graph is queried with `requestGraph`,
 * which posts to the Atlassian GraphQL gateway (`/gateway/api/graphql`)
 * as the same user. If the gateway has no opinion about the work item,
 * we try `requestTeamworkGraph` (the Teamwork Graph endpoint on that
 * gateway) and finally fall back to the Jira assignee or reporter.
 */

import api, { route } from '@forge/api';
import { adfToPlainText } from './adf';
import { handleMcpRequest, calculatePostureScore, fallbackThreat, offlineVulnerability, hasComplianceSignal } from './mcpTools';
import { saveAuditRecord, readAuditRecord, readAuditRecords } from './storage';

/**
 * Panel and Rovo calls run as the current user, so Jira applies that user's
 * permissions. The product trigger has no user session, so it switches this
 * to the app for the length of one invocation and resets it afterwards.
 */
let requestMode = 'user';

export function setRequestMode(mode) {
  requestMode = mode === 'app' ? 'app' : 'user';
}

function product() {
  return requestMode === 'app' ? api.asApp() : api.asUser();
}

const INCIDENT_SUMMARY = 'CVE-2024-3094 / Payment Gateway OAuth Token Replay Vulnerability';
const PROJECT_KEY_PATTERN = /^[A-Z][A-Z0-9_]+$/;

/**
 * Pull an issue key out of either a Rovo action payload or a Forge UI context.
 * Rovo sometimes nests the product context, and the issue panel always puts
 * the work item on `context.extension.issue`. Checking each spot keeps both
 * entry points on the same function.
 */
export function resolveAuditTarget(payload = {}, context = {}) {
  const merged = {
    ...(payload.context || {}),
    ...(context || {})
  };
  const extension = merged.extension || {};
  const issue = extension.issue || extension.jira?.issue || {};
  const project = extension.project || {};

  const issueKey = firstString(
    payload.issueKey,
    payload.issue && payload.issue.key,
    issue.key
  );

  return {
    issueKey: issueKey ? issueKey.toUpperCase() : null,
    issueId: firstString(payload.issueId, issue.id),
    projectKey: firstString(payload.projectKey, project.key, issueKey && issueKey.split('-')[0]),
    cloudId: firstString(payload.cloudId, merged.cloudId),
    siteUrl: trimTrailingSlash(firstString(payload.siteUrl, merged.siteUrl))
  };
}

function firstString(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) {
      return value.trim();
    }
  }
  return null;
}

function trimTrailingSlash(value) {
  if (!value) {
    return null;
  }
  return value.endsWith('/') ? value.slice(0, -1) : value;
}

/**
 * Read a product REST response. Forge returns a fetch Response, including
 * for error statuses, so we parse the body ourselves and surface Jira's
 * errorMessages instead of a generic "non-2xx" string.
 */
async function readJson(response, label) {
  const text = await response.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch (parseError) {
      body = { raw: text };
    }
  }

  if (!response.ok) {
    const detail = (body && Array.isArray(body.errorMessages) && body.errorMessages.join('; '))
      || (body && body.errors && JSON.stringify(body.errors))
      || (body && body.message)
      || text
      || response.statusText;
    const error = new Error(`${label} failed (${response.status}): ${detail}`);
    error.status = response.status;
    throw error;
  }

  return body || {};
}

const JSON_HEADERS = {
  Accept: 'application/json',
  'Content-Type': 'application/json'
};

async function getIssue(issueKey) {
  const response = await product().requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,assignee,reporter,creator,project,subtasks,status`
  );
  return readJson(response, `Load ${issueKey}`);
}

async function getSiteUrl(target) {
  if (target.siteUrl) {
    return target.siteUrl;
  }
  try {
    const response = await product().requestJira(route`/rest/api/3/serverInfo`);
    const info = await readJson(response, 'Load Jira site');
    return trimTrailingSlash(info.baseUrl);
  } catch (error) {
    console.warn(`AegisAudit could not resolve the site URL: ${error.message}`);
    return null;
  }
}

function browseUrl(siteUrl, issueKey) {
  if (!siteUrl || !issueKey) {
    return null;
  }
  const origin = String(siteUrl).replace(/\/$/, '').replace(/\/jira$/, '');
  return `${origin}/browse/${issueKey}`;
}

const ISSUE_KEY_PATTERN = /^[A-Z][A-Z0-9_]+-\d+$/;

function isSubtaskIssue(issue) {
  const fields = (issue && issue.fields) || {};
  const type = fields.issuetype || {};
  if (type.subtask === true || type.hierarchyLevel === -1) {
    return true;
  }
  return Boolean(fields.parent && (fields.parent.key || fields.parent.id));
}

function statusCategoryOf(fields) {
  const status = fields && fields.status;
  const key = status && status.statusCategory && status.statusCategory.key;
  if (key === 'done' || key === 'indeterminate' || key === 'new') {
    return key;
  }
  const name = String((status && status.name) || '').toLowerCase();
  if (name === 'done' || name === 'closed' || name === 'resolved') {
    return 'done';
  }
  if (name.includes('progress') || name.includes('review')) {
    return 'indeterminate';
  }
  return 'new';
}

function mapChildIssue(issue) {
  const fields = (issue && issue.fields) || {};
  return {
    key: issue.key,
    summary: fields.summary || '',
    statusCategory: statusCategoryOf(fields),
    statusName: (fields.status && fields.status.name) || 'To Do',
    labels: Array.isArray(fields.labels) ? fields.labels : [],
    parentKey: fields.parent && fields.parent.key
  };
}

async function searchIssues(jql, fields, limit) {
  const collected = [];
  let nextPageToken;
  while (collected.length < limit) {
    const payload = {
      jql,
      maxResults: Math.min(50, limit - collected.length),
      fields
    };
    if (nextPageToken) {
      payload.nextPageToken = nextPageToken;
    }
    const response = await product().requestJira(route`/rest/api/3/search/jql`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify(payload)
    });
    const body = await readJson(response, 'Search Jira');
    const page = Array.isArray(body.issues) ? body.issues : [];
    collected.push(...page);
    if (!body.nextPageToken || page.length === 0) {
      break;
    }
    nextPageToken = body.nextPageToken;
  }
  return collected;
}

/**
 * Live children of a parent. The stored remediation plan is only two titles,
 * so scoring must not stop there: a later Done child would otherwise stay
 * out of the total and the panel would keep saying 0/2.
 */
async function loadChildSubtasks(issueKey) {
  if (!ISSUE_KEY_PATTERN.test(String(issueKey || ''))) {
    return [];
  }
  try {
    const issues = await searchIssues(
      `parent = ${issueKey} ORDER BY key ASC`,
      ['summary', 'status', 'issuetype', 'parent', 'labels'],
      50
    );
    return issues.map(mapChildIssue);
  } catch (error) {
    console.warn(`AegisAudit child lookup failed for ${issueKey}: ${error.message}`);
    return [];
  }
}

async function loadChildrenForParents(parentKeys) {
  const grouped = {};
  const safe = [];
  (parentKeys || []).forEach((key) => {
    grouped[key] = [];
    if (ISSUE_KEY_PATTERN.test(key)) {
      safe.push(key);
    }
  });
  if (safe.length === 0) {
    return grouped;
  }
  try {
    const issues = await searchIssues(
      `parent in (${safe.join(',')}) ORDER BY key ASC`,
      ['summary', 'status', 'issuetype', 'parent', 'labels'],
      100
    );
    issues.forEach((issue) => {
      const child = mapChildIssue(issue);
      if (child.parentKey && grouped[child.parentKey]) {
        grouped[child.parentKey].push(child);
      }
    });
  } catch (error) {
    console.warn(`AegisAudit bulk child lookup failed: ${error.message}`);
  }
  return grouped;
}

function sameSummary(left, right) {
  return String(left || '').trim().toLowerCase() === String(right || '').trim().toLowerCase();
}

function vulnerabilityFromRecord(record) {
  const threatId = record.threatId || null;
  const cveId = threatId && String(threatId).indexOf('CVE-') === 0 ? threatId : null;
  const cvssScore = Number(record.cvssScore);
  return {
    cveId,
    threatId,
    cvssScore: Number.isFinite(cvssScore) ? cvssScore : 5,
    cvssVector: record.cvssVector || null,
    cvssSeverity: cvssScore >= 9 ? 'CRITICAL' : cvssScore >= 7 ? 'HIGH' : 'MEDIUM',
    fallback: record.nvd !== 'LIVE',
    source: record.nvd === 'LIVE' ? 'nvd' : 'fallback',
    description: 'Stored audit snapshot. Sub-task statuses were read from Jira just now.'
  };
}

/**
 * Atlassian Document Format paragraph list. Jira Cloud rejects plain-text
 * descriptions on the v3 API, so every write uses a small ADF document.
 */
function adfFromParagraphs(paragraphs) {
  return {
    type: 'doc',
    version: 1,
    content: paragraphs.filter(Boolean).map((text) => ({
      type: 'paragraph',
      content: [{ type: 'text', text: String(text) }]
    }))
  };
}

function scenarioParagraphs() {
  return [
    'FinTech security incident. A payment gateway is exposed to OAuth refresh-token replay.',
    'Primary vulnerability: CVE-2024-3094. The upstream defect is a supply-chain backdoor in xz/liblzma 5.6.0 and 5.6.1. The gateway build ingested that library on the authentication path.',
    'Frameworks in scope: SOC 2 Type II (CC6 logical access, CC7 monitoring, CC8 change management) and PCI-DSS 4.0 (requirements 6 and 8). Payment tokens and cardholder authentication material are in scope.',
    'Business impact: replayed refresh tokens can impersonate a merchant inside the cardholder data environment. Production signing keys issued before containment must be treated as compromised.',
    'Containment requested by AegisAudit: patch the auth middleware so each refresh token carries a one-time jti, and rotate production OAuth keys and client secrets.'
  ];
}

async function seedScenario(issueKey) {
  const response = await product().requestJira(
    route`/rest/api/3/issue/${issueKey}`,
    {
      method: 'PUT',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        fields: {
          summary: INCIDENT_SUMMARY,
          description: adfFromParagraphs(scenarioParagraphs())
        }
      })
    }
  );
  await readJson(response, `Update ${issueKey}`);
  return {
    key: issueKey,
    summary: INCIDENT_SUMMARY
  };
}

/**
 * Direct object query against Teamwork Graph.
 * `jiraWorkItem` is a top-level field and the id is the work item ARI.
 * Assignee is the system-owner candidate. Reporter is the security-reviewer
 * candidate when that person is different. Both are Atlassian users, which
 * is why the manifest requests read:graph:user:atlassian.
 */
const OWNERSHIP_QUERY = `
  query aegisWorkItemOwnership($id: ID!) {
    jiraWorkItem(id: $id) {
      id
      key
      summary
      webUrl
      assignee {
        name
      }
      reporter {
        name
      }
    }
  }
`;

async function queryTeamworkGraph(target, issue) {
  const cloudId = target.cloudId;
  const issueId = (issue && issue.id) || target.issueId;
  if (!cloudId || !issueId) {
    return {
      queried: false,
      source: null,
      workItem: null,
      note: 'Teamwork Graph was skipped because the Forge context had no cloud id or work item id. Ownership falls back to the Jira assignee or reporter.'
    };
  }

  const variables = {
    id: `ari:cloud:jira:${cloudId}:issue/${issueId}`
  };

  // requestGraph is the documented @forge/api client for /gateway/api/graphql.
  // Teamwork Graph objects are served from that gateway. If this deployment's
  // gateway does not expose jiraWorkItem on requestGraph, the Teamwork Graph
  // client is the supported second hop and still uses the same query.
  const attempts = [
    { source: 'requestGraph', run: () => product().requestGraph(OWNERSHIP_QUERY, variables, {}) }
  ];
  if (typeof product().requestTeamworkGraph === 'function') {
    attempts.push({
      source: 'requestTeamworkGraph',
      run: () => product().requestTeamworkGraph(OWNERSHIP_QUERY, variables)
    });
  }

  const notes = [];
  for (const attempt of attempts) {
    try {
      const response = await attempt.run();
      const body = await response.json();
      const workItem = body && body.data && body.data.jiraWorkItem;
      if (workItem && (workItem.assignee || workItem.reporter || workItem.key)) {
        return {
          queried: true,
          source: attempt.source,
          workItem,
          note: null
        };
      }
      const graphError = body && Array.isArray(body.errors) && body.errors[0] && body.errors[0].message;
      notes.push(`${attempt.source} returned no owner${graphError ? `: ${graphError}` : ''}`);
    } catch (error) {
      notes.push(`${attempt.source} failed: ${error.message}`);
    }
  }

  return {
    queried: true,
    source: null,
    workItem: null,
    note: `${notes.join(' ')} Ownership falls back to the Jira assignee or reporter.`
  };
}

function humanDisplay(name, user) {
  if (!name || isAppIdentity(user || { displayName: name })) {
    return null;
  }
  return name;
}

function isAppIdentity(userOrPerson) {
  if (!userOrPerson) {
    return false;
  }
  if (userOrPerson.accountType === 'app') {
    return true;
  }
  const raw = String(userOrPerson.displayName || userOrPerson.name || '').toLowerCase();
  const compact = raw.replace(/[\s_-]+/g, '');
  return compact === 'aegisaudit' || raw.includes('aegis-audit') || raw.includes('aegisaudit');
}

function toPerson(user, source) {
  if (!user || isAppIdentity(user)) {
    return null;
  }
  const displayName = user.displayName || user.name || null;
  if (!displayName) {
    return null;
  }
  return {
    accountId: user.accountId || null,
    accountType: user.accountType || null,
    displayName,
    source
  };
}

async function loadRecentContributors(issueKey) {
  try {
    const response = await product().requestJira(
      route`/rest/api/3/issue/${issueKey}/changelog?maxResults=30`
    );
    const body = await readJson(response, `Load changelog for ${issueKey}`);
    const histories = Array.isArray(body.values) ? body.values : [];
    const people = [];
    const seen = new Set();
    for (const history of histories) {
      const person = toPerson(history.author, 'jira-changelog');
      if (!person || seen.has(person.displayName)) {
        continue;
      }
      seen.add(person.displayName);
      people.push(person);
      if (people.length >= 5) {
        break;
      }
    }
    return people;
  } catch (error) {
    console.warn(`AegisAudit changelog lookup failed: ${error.message}`);
    return [];
  }
}

function chooseOwner(graph, jiraPeople) {
  const graphAssignee = graph && graph.workItem && graph.workItem.assignee && graph.workItem.assignee.name;
  if (graphAssignee && !isAppIdentity({ displayName: graphAssignee })) {
    return {
      displayName: graphAssignee,
      accountId: null,
      source: 'teamwork-graph'
    };
  }
  const graphReporter = graph && graph.workItem && graph.workItem.reporter && graph.workItem.reporter.name;
  if (graphReporter && !isAppIdentity({ displayName: graphReporter })) {
    return {
      displayName: graphReporter,
      accountId: null,
      source: 'teamwork-graph'
    };
  }
  return jiraPeople.assignee
    || jiraPeople.reporter
    || jiraPeople.creator
    || { displayName: 'Unassigned', accountId: null, source: 'fallback' };
}

/**
 * Pick a second person to review the audit. Prefer the graph reporter when
 * the graph assignee is the owner, then a changelog contributor, then the
 * Jira reporter. A fresh site with one user falls back to that same person
 * instead of throwing.
 */
function chooseReviewer(graph, jiraPeople, contributors, owner) {
  const graphAssignee = graph && graph.workItem && graph.workItem.assignee && graph.workItem.assignee.name;
  const graphReporter = graph && graph.workItem && graph.workItem.reporter && graph.workItem.reporter.name;
  const candidates = [];
  if (graphReporter && !isAppIdentity({ displayName: graphReporter })) {
    candidates.push({ displayName: graphReporter, accountId: null, source: 'teamwork-graph' });
  }
  if (graphAssignee && !isAppIdentity({ displayName: graphAssignee })) {
    candidates.push({ displayName: graphAssignee, accountId: null, source: 'teamwork-graph' });
  }
  contributors.forEach((person) => {
    if (isAppIdentity(person)) {
      return;
    }
    candidates.push({
      displayName: person.displayName,
      accountId: person.accountId,
      source: person.source === 'jira-changelog' ? 'jira-contributor' : person.source
    });
  });
  if (jiraPeople.reporter) {
    candidates.push(jiraPeople.reporter);
  }
  if (jiraPeople.assignee) {
    candidates.push(jiraPeople.assignee);
  }
  const distinct = candidates.find((person) => person.displayName && !isAppIdentity(person) && person.displayName !== owner.displayName);
  if (distinct) {
    return distinct;
  }
  return {
    displayName: owner.displayName,
    accountId: owner.accountId || null,
    source: 'fallback-same-as-owner'
  };
}

function specNeedles(classification) {
  const domain = classification && classification.domain;
  const base = domain === 'healthcare'
    ? ['hipaa', 'phi', 'ehr', 'encryption', 'patient']
    : domain === 'fintech'
      ? ['payment', 'oauth', 'gateway', 'pci', 'token']
      : ['soc', 'change', 'access'];
  const terms = classification && Array.isArray(classification.terms) ? classification.terms : [];
  return [...new Set([...base, ...terms])];
}

function scoreSpecTitle(title, classification) {
  const haystack = String(title || '').toLowerCase();
  return specNeedles(classification).reduce((score, needle) => (
    haystack.includes(String(needle).toLowerCase()) ? score + 3 : score
  ), 0);
}

/**
 * Rank Confluence pages against the detected domain. A healthcare issue
 * prefers "HIPAA PHI Encryption Standard". A payment issue prefers
 * "Payment Gateway OAuth Spec". Pages that score zero are dropped so the
 * panel does not show an unrelated recent page as if it were evidence.
 */
async function findArchitectureSpecs(siteUrl, classification) {
  const needles = specNeedles(classification).slice(0, 6);
  const cql = needles.length
    ? `type=page AND (${needles.map((needle) => `title~"${needle}"`).join(' OR ')})`
    : 'type=page';
  try {
    const response = await product().requestConfluence(
      route`/wiki/rest/api/search?cql=${cql}&limit=15`
    );
    const body = await readJson(response, 'Search Confluence');
    const results = Array.isArray(body.results) ? body.results : [];
    const pages = results.map((result) => {
      const title = result.title || (result.content && result.content.title) || 'Untitled page';
      return {
        title,
        url: absoluteWikiUrl(siteUrl, result.url || (result.content && result.content._links && result.content._links.webui)),
        score: scoreSpecTitle(title, classification),
        source: 'confluence-keyword',
        attribution: 'Confluence Keyword Match'
      };
    }).filter((page) => page.score > 0)
      .sort((left, right) => right.score - left.score)
      .slice(0, 5);
    return { source: pages.length ? 'confluence-keyword' : 'none', pages };
  } catch (error) {
    console.warn(`AegisAudit Confluence search failed: ${error.message}`);
    return { source: 'none', pages: [] };
  }
}

function absoluteWikiUrl(siteUrl, href) {
  if (!href) {
    return null;
  }
  if (href.startsWith('http://') || href.startsWith('https://')) {
    return href;
  }
  if (!siteUrl) {
    return href;
  }
  if (href.startsWith('/wiki')) {
    return `${siteUrl}${href}`;
  }
  const path = href.startsWith('/') ? href : `/${href}`;
  return `${siteUrl}/wiki${path}`;
}

/**
 * Assemble the read-model the panel, the report, and the Rovo formatter share.
 * `seedScenario: true` rewrites the current work item into the FinTech incident.
 * Optional lookups record a note instead of throwing, so an empty developer
 * site still produces a result.
 */
async function callMcp(name, args) {
  const result = await handleMcpRequest({
    method: 'tools/call',
    params: { name, arguments: args }
  });
  return result.structuredContent;
}

export async function gatherAuditContext(target, options = {}) {
  if (!target.issueKey) {
    throw new Error('Provide a Jira issue key, or open AegisAudit from a work item.');
  }

  const notes = [];
  let issue = await getIssue(target.issueKey);
  const siteUrl = await getSiteUrl(target);
  let seeded = null;
  if (options.seedScenario) {
    try {
      seeded = await seedScenario(target.issueKey);
      issue = await getIssue(target.issueKey);
    } catch (error) {
      notes.push(`Could not load the sample FinTech breach: ${error.message}`);
    }
  }

  const projectKey = (issue.fields && issue.fields.project && issue.fields.project.key) || target.projectKey;
  const fields = issue.fields || {};
  const issueText = `${fields.summary || ''}\n${adfToPlainText(fields.description)}`;
  const classification = await callMcp('classify_work_item', { text: issueText });
  const vulnerability = classification.cveId
    ? await callMcp('lookup_nvd_cve', { cveId: classification.cveId, domain: classification.domain })
    : await callMcp('search_nvd_keywords', { keywords: classification.terms, domain: classification.domain });
  if (vulnerability.fallback) {
    notes.push(`NVD fallback used: ${vulnerability.fallbackReason}`);
  }

  const compliance = await callMcp('lookup_soc2_hipaa_controls', {
    cveId: vulnerability.cveId,
    threatId: vulnerability.threatId,
    severity: vulnerability.cvssSeverity,
    domain: classification.domain,
    terms: classification.terms
  });
  const remediationPlan = (await callMcp('plan_remediation', {
    domain: classification.domain,
    terms: classification.terms,
    cveId: vulnerability.cveId,
    threatId: vulnerability.threatId
  })).tasks;

  const graph = await queryTeamworkGraph(
    { ...target, siteUrl },
    issue
  );
  if (graph.note) {
    notes.push(graph.note);
  }

  const jiraPeople = {
    assignee: toPerson(fields.assignee, 'jira-assignee'),
    reporter: toPerson(fields.reporter, 'jira-reporter'),
    creator: toPerson(fields.creator, 'jira-creator')
  };
  const owner = chooseOwner(graph, jiraPeople);
  if (owner.source !== 'teamwork-graph') {
    notes.push(`System owner resolved from ${owner.source} (${owner.displayName}).`);
  }

  const changelogPeople = await loadRecentContributors(target.issueKey);
  const contributors = uniquePeople([
    ...changelogPeople,
    jiraPeople.assignee,
    jiraPeople.reporter,
    jiraPeople.creator
  ]);
  const reviewer = chooseReviewer(graph, jiraPeople, contributors, owner);
  if (reviewer.source === 'fallback-same-as-owner') {
    notes.push('No second collaborator was visible, so the security reviewer falls back to the system owner.');
  }

  const specs = await findArchitectureSpecs(siteUrl, classification);
  if (specs.pages.length === 0) {
    notes.push('No Confluence page title matched this domain. Related specs stay empty rather than showing an unrelated page.');
  }

  const already = await loadChildSubtasks(target.issueKey);
  const risk = scoreWithNvd(
    vulnerability,
    classification.domain,
    already.map((child) => child.statusCategory)
  );

  return {
    issue: {
      key: target.issueKey,
      id: issue.id,
      summary: seeded ? seeded.summary : fields.summary,
      url: browseUrl(siteUrl, target.issueKey),
      projectKey,
      seeded: Boolean(seeded)
    },
    classification,
    vulnerability,
    compliance,
    remediationPlan,
    risk,
    owner,
    reviewer,
    contributors,
    specs: specs.pages,
    graphSource: graph.source,
    siteUrl,
    mcpToolsUsed: [
      'classify_work_item',
      classification.cveId ? 'lookup_nvd_cve' : 'search_nvd_keywords',
      'lookup_soc2_hipaa_controls',
      'plan_remediation',
      'score_compliance_risk'
    ],
    notes
  };
}

function uniquePeople(people) {
  const seen = new Set();
  const result = [];
  for (const person of people) {
    if (!person || seen.has(person.displayName)) {
      continue;
    }
    seen.add(person.displayName);
    result.push(person);
  }
  return result;
}

async function findSubtaskType(projectKey) {
  const response = await product().requestJira(
    route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`
  );
  const body = await readJson(response, `Load issue types for ${projectKey}`);
  const types = body.issueTypes || body.values || [];
  const match = (Array.isArray(types) ? types : []).find(
    (type) => type.subtask === true || type.hierarchyLevel === -1
  );
  if (!match) {
    throw new Error(`Project ${projectKey} has no sub-task issue type, so remediation work items could not be created.`);
  }
  return match;
}

function existingSubtasks(issue) {
  const subtasks = issue && issue.fields && Array.isArray(issue.fields.subtasks)
    ? issue.fields.subtasks
    : [];
  return subtasks.map((subtask) => ({
    key: subtask.key,
    summary: subtask.fields && subtask.fields.summary,
    statusCategory: statusCategoryOf(subtask.fields),
    statusName: (subtask.fields && subtask.fields.status && subtask.fields.status.name) || 'To Do'
  }));
}

export function attributionLabel(source) {
  switch (source) {
    case 'teamwork-graph':
      return 'Teamwork Graph';
    case 'jira-contributor':
    case 'jira-changelog':
      return 'Graph Collaborator';
    case 'jira-reporter':
      return 'Fallback: Jira Reporter';
    case 'jira-assignee':
      return 'Fallback: Jira Assignee';
    case 'jira-creator':
      return 'Fallback: Jira Creator';
    case 'confluence-keyword':
      return 'Confluence Keyword Match';
    case 'fallback-same-as-owner':
      return 'Fallback: same as system owner';
    default:
      return source || 'Fallback';
  }
}

function scoreWithNvd(vulnerability, domain, subtaskStatuses) {
  const risk = calculatePostureScore({
    cvssScore: vulnerability && vulnerability.cvssScore,
    domain,
    subtaskStatuses
  });
  risk.nvd = vulnerability && vulnerability.fallback ? 'FALLBACK' : 'LIVE';
  return risk;
}

/**
 * Create the two remediation sub-tasks. Re-running the demo finds an existing
 * child with the same summary and leaves it alone, which keeps a judge's
 * project from filling up with duplicates.
 */
export async function createRemediationSubtasks(target, existingContext) {
  const context = existingContext || await gatherAuditContext(target, { seedScenario: false });
  const notes = [];
  const projectKey = context.issue.projectKey;
  if (!projectKey) {
    throw new Error('The parent work item has no project key.');
  }

  const already = await loadChildSubtasks(context.issue.key);
  let subtaskType = null;
  const created = [];

  const blueprints = context.remediationPlan || [];
  if (blueprints.length === 0) {
    throw new Error('The audit did not produce remediation tasks for this work item.');
  }
  for (const blueprint of blueprints) {
    const found = already.find((subtask) => sameSummary(subtask.summary, blueprint.summary));
    if (found) {
      created.push({
        key: found.key,
        summary: blueprint.summary,
        url: browseUrl(context.siteUrl, found.key),
        statusCategory: found.statusCategory || 'new',
        created: false
      });
      continue;
    }

    if (!subtaskType) {
      subtaskType = await findSubtaskType(projectKey);
    }

    const response = await product().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        fields: {
          project: { key: projectKey },
          parent: { key: context.issue.key },
          issuetype: { id: subtaskType.id },
          summary: blueprint.summary,
          labels: ['aegis-remediation'],
          description: adfFromParagraphs([
            blueprint.detail,
            `Parent incident: ${context.issue.key}. Threat: ${context.vulnerability.cveId || context.vulnerability.threatId}. System owner: ${context.owner.displayName}. Security reviewer: ${context.reviewer.displayName}.`
          ])
        }
      })
    });
    const body = await readJson(response, `Create sub-task "${blueprint.summary}"`);
    created.push({
      key: body.key,
      summary: blueprint.summary,
      url: browseUrl(context.siteUrl, body.key),
      statusCategory: 'new',
      created: true
    });
  }

  if (created.length > 0 && created.every((subtask) => !subtask.created)) {
    notes.push('Remediation sub-tasks already existed. The posture score uses their current Jira statuses.');
  }

  return { subtasks: created, notes };
}

function reportTitle(issueKey) {
  return `SOC2 & Security Incident Audit Report - ${issueKey}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildReportStorage(context, subtasks) {
  const vulnerability = context.vulnerability;
  const controlRows = context.compliance.controls.map((control) => (
    `<tr><td>${escapeHtml(control.framework)}</td><td>${escapeHtml(control.control)}</td><td>${escapeHtml(control.status)}</td><td>${escapeHtml(control.gap)}</td></tr>`
  )).join('');
  const people = context.contributors.map((person) => `<li>${escapeHtml(person.displayName)}</li>`).join('');
  const pages = context.specs.length
    ? context.specs.map((page) => `<li><a href="${escapeHtml(page.url || '#')}">${escapeHtml(page.title)}</a></li>`).join('')
    : '<li>No related Confluence page was visible to the acting user.</li>';
  const tasks = (subtasks || []).map((subtask) => `<li>${escapeHtml(subtask.key)} — ${escapeHtml(subtask.summary)}</li>`).join('')
    || '<li>Remediation sub-tasks were not created in this run.</li>';
  const references = (vulnerability.references || []).map((url) => `<li><a href="${escapeHtml(url)}">${escapeHtml(url)}</a></li>`).join('');

  return [
    '<h1>SOC2 &amp; Security Incident Audit Report</h1>',
    `<p><strong>Domain:</strong> ${escapeHtml(context.classification && context.classification.domainLabel)}</p>`,
    `<p><strong>Work item:</strong> ${escapeHtml(context.issue.key)} — ${escapeHtml(context.issue.summary)}</p>`,
    `<p><strong>Risk score:</strong> ${escapeHtml(context.risk && context.risk.current)} / 100 — ${escapeHtml(context.risk && context.risk.lifecycle)}. ${escapeHtml(context.risk && context.risk.breakdown)}. NVD ${escapeHtml(context.risk && context.risk.nvd)}.</p>`,
    `<p><strong>Threat:</strong> ${escapeHtml(vulnerability.cveId || vulnerability.threatId)} (${escapeHtml(vulnerability.cvssSeverity)} ${escapeHtml(vulnerability.cvssScore)}). Source: ${escapeHtml(vulnerability.source)}.</p>`,
    `<p>${escapeHtml(vulnerability.description)}</p>`,
    `<p><strong>System owner:</strong> ${escapeHtml(context.owner.displayName)} (${escapeHtml(context.owner.source)}).</p>`,
    `<p><strong>Security reviewer:</strong> ${escapeHtml(context.reviewer && context.reviewer.displayName)} (${escapeHtml(context.reviewer && context.reviewer.source)}).</p>`,
    '<h2>Recent contributors</h2>',
    `<ul>${people || '<li>No contributors were recorded.</li>'}</ul>`,
    '<h2>Control assessment</h2>',
    '<table><tbody><tr><th>Framework</th><th>Control</th><th>Status</th><th>Gap</th></tr>',
    controlRows,
    '</tbody></table>',
    '<h2>Remediation sub-tasks</h2>',
    `<ul>${tasks}</ul>`,
    '<h2>Related architecture pages</h2>',
    `<ul>${pages}</ul>`,
    references ? `<h2>References</h2><ul>${references}</ul>` : '',
    '<p>Generated by AegisAudit for a FinTech / Healthcare SOC 2, PCI-DSS, and HIPAA review. This page was published by the acting user through the Forge app.</p>'
  ].join('');
}

async function findWritableSpace() {
  const response = await product().requestConfluence(route`/wiki/api/v2/spaces?limit=25`);
  const body = await readJson(response, 'List Confluence spaces');
  const spaces = Array.isArray(body.results) ? body.results : [];
  const globalSpaces = spaces.filter((space) => space.type !== 'personal');
  const pool = globalSpaces.length ? globalSpaces : spaces;
  if (pool.length === 0) {
    throw new Error('No Confluence space is visible to this user, so the audit report could not be published.');
  }
  const preferred = pool.find((space) => /sec|audit|comp|eng|dev|team/i.test(`${space.key} ${space.name}`));
  return preferred || pool[0];
}

async function findReportPage(spaceId, title) {
  const response = await product().requestConfluence(
    route`/wiki/api/v2/pages?space-id=${spaceId}&title=${title}&limit=5`
  );
  const body = await readJson(response, 'Look up audit report');
  const results = Array.isArray(body.results) ? body.results : [];
  return results.find((page) => page.title === title) || null;
}

function pageWebUrl(siteUrl, page) {
  const webui = page && page._links && page._links.webui;
  const base = page && page._links && page._links.base;
  if (base && webui) {
    return `${base}${webui}`;
  }
  return absoluteWikiUrl(siteUrl, webui || (page && page.id ? `/pages/${page.id}` : null));
}

/**
 * Read the two remediation children if they are already on the work item.
 * Publishing a report must not create work items; that is a separate action.
 */
async function listRemediationSubtasks(context) {
  const issue = await getIssue(context.issue.key);
  return existingSubtasks(issue)
    .filter((subtask) => (context.remediationPlan || []).some((blueprint) => blueprint.summary === subtask.summary))
    .map((subtask) => ({
      key: subtask.key,
      summary: subtask.summary,
      url: browseUrl(context.siteUrl, subtask.key),
      created: false
    }));
}

/**
 * Create the report page, or update it in place when this incident was
 * already published. Confluence requires a unique title per space and a
 * version increment on every update.
 */
export async function publishAuditReport(target, existingContext, existingSubtasks) {
  const context = existingContext || await gatherAuditContext(target, { seedScenario: false });
  const subtasks = existingSubtasks || await listRemediationSubtasks(context);
  const space = await findWritableSpace();
  const title = reportTitle(context.issue.key);
  const storage = buildReportStorage(context, subtasks);
  const spaceId = String(space.id);
  const existing = await findReportPage(spaceId, title);

  let page;
  let updated = false;
  if (existing) {
    const current = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages/${existing.id}`),
      'Load existing audit report'
    );
    const nextVersion = (current.version && current.version.number ? current.version.number : 1) + 1;
    page = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages/${existing.id}`, {
        method: 'PUT',
        headers: JSON_HEADERS,
        body: JSON.stringify({
          id: existing.id,
          status: 'current',
          title,
          spaceId,
          body: {
            representation: 'storage',
            value: storage
          },
          version: {
            number: nextVersion,
            message: 'AegisAudit refresh'
          }
        })
      }),
      'Update audit report'
    );
    updated = true;
  } else {
    page = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages`, {
        method: 'POST',
        headers: JSON_HEADERS,
        body: JSON.stringify({
          spaceId,
          status: 'current',
          title,
          body: {
            representation: 'storage',
            value: storage
          }
        })
      }),
      'Create audit report'
    );
  }

  return {
    id: page.id,
    title: 'SOC2 & Security Incident Audit Report',
    pageTitle: page.title || title,
    spaceKey: space.key,
    url: pageWebUrl(context.siteUrl, page),
    updated,
    notes: updated ? ['Updated the existing Confluence audit report.'] : []
  };
}

/**
 * One-click path used by the issue panel. Each mutating step is isolated so
 * a missing sub-task type or an empty Confluence site still returns the
 * vulnerability and control assessment.
 */
function refreshRisk(analysis, subtasks) {
  analysis.risk = scoreWithNvd(
    analysis.vulnerability,
    analysis.classification && analysis.classification.domain,
    (subtasks || []).map((subtask) => subtask.statusCategory || 'new')
  );
  return analysis.risk;
}

export async function rememberAudit(analysis, report) {
  if (!analysis || !analysis.issue) {
    return;
  }
  await saveAuditRecord({
    issueKey: analysis.issue.key,
    summary: analysis.issue.summary,
    domain: analysis.classification && analysis.classification.domain,
    domainLabel: analysis.classification && analysis.classification.domainLabel,
    threatId: analysis.vulnerability.cveId || analysis.vulnerability.threatId,
    cvssScore: analysis.vulnerability.cvssScore,
    cvssVector: analysis.vulnerability.cvssVector,
    nvd: analysis.risk && analysis.risk.nvd,
    owner: analysis.owner && analysis.owner.displayName,
    ownerSource: analysis.owner && analysis.owner.source,
    reviewer: analysis.reviewer && analysis.reviewer.displayName,
    reviewerSource: analysis.reviewer && analysis.reviewer.source,
    plan: (analysis.remediationPlan || []).map((task) => task.summary),
    reportUrl: report && report.url,
    updatedAt: new Date().toISOString()
  });
}

/**
 * Panel path. `seedScenario` loads the CVE-2024-3094 sample first.
 * The autonomous path leaves the work item text alone and classifies it.
 * Sub-task creation is isolated from publishing so a missing issue type
 * still returns the score and the control table.
 */
export async function runIssueAudit(target, options = {}) {
  const analysis = await gatherAuditContext(target, { seedScenario: Boolean(options.seedScenario) });
  const notes = [...analysis.notes];
  let subtasks = [];
  let report = null;

  let createdKeys = new Set();
  try {
    const remediation = await createRemediationSubtasks(target, analysis);
    notes.push(...remediation.notes);
    createdKeys = new Set(remediation.subtasks.filter((subtask) => subtask.created).map((subtask) => subtask.key));
    subtasks = remediation.subtasks;
  } catch (error) {
    notes.push(error.message);
  }

  try {
    const liveChildren = await loadChildSubtasks(analysis.issue.key);
    if (liveChildren.length) {
      subtasks = liveChildren.map((subtask) => ({
        ...subtask,
        url: browseUrl(analysis.siteUrl, subtask.key),
        created: createdKeys.has(subtask.key)
      }));
    }
    refreshRisk(analysis, subtasks);
  } catch (error) {
    notes.push(error.message);
  }

  try {
    report = await publishAuditReport(target, analysis, subtasks);
    notes.push(...(report.notes || []));
  } catch (error) {
    notes.push(error.message);
  }
  await rememberAudit(analysis, report);

  return {
    analysis,
    subtasks,
    report,
    notes
  };
}

export async function runDemoAudit(target) {
  return runIssueAudit(target, { seedScenario: true });
}

/**
 * Refresh the panel from the live work item and the stored CVSS snapshot.
 * Sub-task status categories are read now, so moving a task to Done changes
 * the score without another NVD call.
 */
export async function syncIssueView(target) {
  if (!target.issueKey) {
    throw new Error('Open AegisAudit from a Jira work item.');
  }
  const issue = await getIssue(target.issueKey);
  const fields = issue.fields || {};
  const classification = await callMcp('classify_work_item', {
    text: `${fields.summary || ''}\n${adfToPlainText(fields.description)}`
  });
  const record = await readAuditRecord(target.issueKey);
  if (!record && !hasComplianceSignal(classification)) {
    return { synced: false };
  }
  const vulnerability = record
    ? {
      cveId: record.threatId && String(record.threatId).indexOf('CVE-') === 0 ? record.threatId : null,
      threatId: record.threatId,
      cvssScore: record.cvssScore,
      cvssVector: record.cvssVector,
      fallback: record.nvd !== 'LIVE',
      source: record.nvd === 'LIVE' ? 'nvd' : 'fallback',
      description: 'Stored audit snapshot. Sub-task statuses were read from Jira just now.'
    }
    : offlineVulnerability(classification.cveId, classification.domain, 'No stored NVD snapshot yet.');
  const compliance = await callMcp('lookup_soc2_hipaa_controls', {
    cveId: vulnerability.cveId,
    threatId: vulnerability.threatId,
    severity: vulnerability.cvssScore >= 9 ? 'CRITICAL' : vulnerability.cvssScore >= 7 ? 'HIGH' : 'MEDIUM',
    domain: classification.domain,
    terms: classification.terms
  });
  const plan = record && Array.isArray(record.plan) ? record.plan : [];
  const liveChildren = await loadChildSubtasks(target.issueKey);
  const subtasks = liveChildren.length ? liveChildren : existingSubtasks(issue);
  const risk = scoreWithNvd(vulnerability, (record && record.domain) || classification.domain, subtasks.map((subtask) => subtask.statusCategory));
  const siteUrl = await getSiteUrl(target);
  return {
    synced: true,
    analysis: {
      issue: {
        key: target.issueKey,
        id: issue.id,
        summary: fields.summary,
        url: browseUrl(siteUrl, target.issueKey),
        projectKey: (fields.project && fields.project.key) || target.projectKey,
        seeded: false
      },
      classification,
      vulnerability,
      compliance,
      remediationPlan: plan.map((summary) => ({ summary })),
      risk,
      owner: {
        displayName: humanDisplay(record && record.owner) || humanDisplay(fields.assignee && fields.assignee.displayName, fields.assignee) || 'Unassigned',
        source: humanDisplay(record && record.owner) ? (record.ownerSource || 'fallback') : (fields.assignee && !isAppIdentity(fields.assignee) ? 'jira-assignee' : 'fallback')
      },
      reviewer: {
        displayName: humanDisplay(record && record.reviewer) || humanDisplay(fields.reporter && fields.reporter.displayName, fields.reporter) || 'Unassigned',
        source: humanDisplay(record && record.reviewer) ? (record.reviewerSource || 'fallback') : (fields.reporter && !isAppIdentity(fields.reporter) ? 'jira-reporter' : 'fallback')
      },
      contributors: [],
      specs: [],
      mcpToolsUsed: ['calculate_posture_score', 'lookup_soc2_hipaa_controls'],
      notes: ['Live sub-task sync. Run the audit to refresh NVD and Confluence matches.']
    },
    subtasks: subtasks.map((subtask) => ({
      ...subtask,
      url: browseUrl(siteUrl, subtask.key),
      created: false
    })),
    report: record && record.reportUrl ? { url: record.reportUrl, title: 'SOC2 & Security Incident Audit Report' } : null,
    notes: []
  };
}

/**
 * SOC 2 / HIPAA attestation comment. The issue key always comes from the
 * Forge context. The panel sends the score and the report link it is showing.
 */
export async function postAuditEvidence(target, evidence = {}) {
  if (!target.issueKey) {
    throw new Error('Open AegisAudit from a Jira work item before posting evidence.');
  }
  const clip = (value, max) => String(value == null ? '' : value).slice(0, max);
  const reportUrl = typeof evidence.reportUrl === 'string' && evidence.reportUrl.startsWith('http')
    ? evidence.reportUrl
    : 'Not published';
  const stamped = new Date().toISOString();
  const response = await product().requestJira(
    route`/rest/api/3/issue/${target.issueKey}/comment`,
    {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        body: adfFromParagraphs([
          `AegisAudit compliance attestation ${stamped}`,
          `Work item: ${target.issueKey}`,
          `Domain: ${clip(evidence.domainLabel, 80)}`,
          `Threat: ${clip(evidence.threatId, 40)}`,
          `Risk score: ${clip(evidence.riskScore, 8)} / 100 — ${clip(evidence.lifecycle, 24)} (${clip(evidence.riskLabel, 20)})`,
          `Score breakdown: ${clip(evidence.breakdown, 240)}`,
          `NVD: ${clip(evidence.nvd, 12)}`,
          `Framework controls checked: ${clip(evidence.frameworks, 300)}`,
          `System owner: ${clip(evidence.owner, 120)}`,
          `Security reviewer: ${clip(evidence.reviewer, 120)}`,
          `Confluence report: ${reportUrl}`
        ])
      })
    }
  );
  const body = await readJson(response, `Comment on ${target.issueKey}`);
  return {
    id: body.id,
    created: stamped,
    issueKey: target.issueKey
  };
}

/**
 * Project posture scan for the Rovo action. The search body matches the
 * current Jira Cloud JQL endpoint. Open work is what a posture report is
 * for, so Done items are excluded while the sort and field list stay as
 * specified. At most four explicit CVEs are sent to NVD; the rest use the
 * domain fallback so the invocation stays inside the function time limit.
 */
export async function auditProjectCompliance(target, options = {}) {
  const projectKey = normalizeProjectKey(target.projectKey);
  if (!projectKey) {
    throw new Error('Provide a Jira project key, or run this action from a work item in that project.');
  }

  const parentOnly = 'issuetype not in subTaskIssueTypes()';
  const jql = options.includeDone
    ? `project = ${projectKey} AND ${parentOnly} ORDER BY created DESC`
    : `project = ${projectKey} AND statusCategory != Done AND ${parentOnly} ORDER BY created DESC`;
  const found = await searchIssues(
    jql,
    ['summary', 'status', 'priority', 'description', 'subtasks', 'labels', 'assignee', 'reporter', 'issuetype', 'parent'],
    options.maxResults || 15
  );
  const issues = found.filter((issue) => !isSubtaskIssue(issue));
  const records = await readAuditRecords(issues.map((issue) => issue.key));
  const childrenByParent = await loadChildrenForParents(issues.map((issue) => issue.key));
  const siteUrl = await getSiteUrl(target);
  const rows = [];
  let liveLookups = 0;

  for (const issue of issues) {
    const fields = issue.fields || {};
    const text = `${fields.summary || ''}\n${adfToPlainText(fields.description)}`.slice(0, 4000);
    const classification = await callMcp('classify_work_item', { text });
    const record = records[issue.key];
    if (record && record.domain) {
      classification.domain = record.domain;
      if (record.domainLabel) {
        classification.domainLabel = record.domainLabel;
      }
    }
    let vulnerability;
    if (record && (record.threatId || record.cvssScore != null)) {
      vulnerability = vulnerabilityFromRecord(record);
    } else if (classification.cveId && liveLookups < 4) {
      liveLookups += 1;
      vulnerability = await callMcp('lookup_nvd_cve', {
        cveId: classification.cveId,
        domain: classification.domain
      });
    } else if (classification.cveId) {
      vulnerability = offlineVulnerability(
        classification.cveId,
        classification.domain,
        'Additional CVEs in this scan use the deterministic fallback table so the invocation can finish.'
      );
    } else {
      vulnerability = fallbackThreat(
        classification.domain,
        'Project scan uses the domain fallback unless the work item names a CVE.'
      );
    }
    const compliance = await callMcp('lookup_soc2_hipaa_controls', {
      cveId: vulnerability.cveId,
      threatId: vulnerability.threatId,
      severity: vulnerability.cvssSeverity,
      domain: classification.domain,
      terms: classification.terms
    });
    const liveChildren = childrenByParent[issue.key] || [];
    const childStatuses = (liveChildren.length ? liveChildren : existingSubtasks(issue))
      .map((child) => child.statusCategory);
    const risk = scoreWithNvd(vulnerability, classification.domain, childStatuses);
    rows.push({
      key: issue.key,
      summary: fields.summary || '',
      status: fields.status && fields.status.name,
      priority: fields.priority && fields.priority.name,
      domain: classification.domain,
      domainLabel: classification.domainLabel,
      threatId: vulnerability.cveId || vulnerability.threatId,
      cvss: vulnerability.cvssScore,
      nvd: risk.nvd,
      score: risk.current,
      label: risk.label,
      lifecycle: risk.lifecycle,
      breakdown: risk.breakdown,
      nonCompliant: compliance.controls.filter((control) => control.status === 'Non-compliant').length,
      controls: compliance.controls.map((control) => ({
        framework: control.framework,
        control: control.control,
        status: control.status
      })),
      frameworks: compliance.frameworks,
      url: `/browse/${issue.key}`,
      owner: humanDisplay(record && record.owner) || humanDisplay(fields.assignee && fields.assignee.displayName, fields.assignee) || 'Unassigned',
      ownerSource: humanDisplay(record && record.owner) ? (record.ownerSource || 'fallback') : (fields.assignee && !isAppIdentity(fields.assignee) ? 'jira-assignee' : 'fallback'),
      reviewer: humanDisplay(record && record.reviewer) || humanDisplay(fields.reporter && fields.reporter.displayName, fields.reporter) || 'Unassigned',
      reviewerSource: humanDisplay(record && record.reviewer) ? (record.reviewerSource || 'fallback') : (fields.reporter && !isAppIdentity(fields.reporter) ? 'jira-reporter' : 'fallback')
    });
  }

  const average = rows.length
    ? Math.round(rows.reduce((sum, row) => sum + row.score, 0) / rows.length)
    : 0;
  const posture = {
    projectKey,
    scanned: rows.length,
    averageScore: average,
    averageLabel: rows.length ? labelFromAverage(average) : 'MITIGATED',
    criticalCount: rows.filter((row) => row.label === 'CRITICAL').length,
    highCount: rows.filter((row) => row.label === 'HIGH').length,
    domains: {
      healthcare: rows.filter((row) => row.domain === 'healthcare').length,
      fintech: rows.filter((row) => row.domain === 'fintech').length,
      soc2: rows.filter((row) => row.domain === 'soc2').length
    },
    lifecycle: {
      open: rows.filter((row) => row.lifecycle === 'OPEN').length,
      planned: rows.filter((row) => row.lifecycle === 'REMEDIATION PLANNED').length,
      inProgress: rows.filter((row) => row.lifecycle === 'IN PROGRESS').length,
      mitigated: rows.filter((row) => row.lifecycle === 'MITIGATED').length
    },
    issues: rows
  };
  if (options.publish === false) {
    return { posture, report: null };
  }
  const report = await publishPostureReport(siteUrl, posture);
  return { posture, report };
}

function labelFromAverage(score) {
  if (score < 40) {
    return 'CRITICAL';
  }
  if (score < 60) {
    return 'HIGH';
  }
  if (score < 75) {
    return 'MODERATE';
  }
  return 'MITIGATED';
}

function normalizeProjectKey(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const key = value.trim().toUpperCase();
  return PROJECT_KEY_PATTERN.test(key) ? key : null;
}

async function publishPostureReport(siteUrl, posture) {
  const space = await findWritableSpace();
  const title = `Executive Compliance Posture Report - ${posture.projectKey}`;
  const storage = buildPostureStorage(posture);
  const spaceId = String(space.id);
  const existing = await findReportPage(spaceId, title);
  let page;
  let updated = false;
  if (existing) {
    const current = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages/${existing.id}`),
      'Load existing posture report'
    );
    const nextVersion = (current.version && current.version.number ? current.version.number : 1) + 1;
    page = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages/${existing.id}`, {
        method: 'PUT',
        headers: JSON_HEADERS,
        body: JSON.stringify({
          id: existing.id,
          status: 'current',
          title,
          spaceId,
          body: { representation: 'storage', value: storage },
          version: { number: nextVersion, message: 'AegisAudit posture refresh' }
        })
      }),
      'Update posture report'
    );
    updated = true;
  } else {
    page = await readJson(
      await product().requestConfluence(route`/wiki/api/v2/pages`, {
        method: 'POST',
        headers: JSON_HEADERS,
        body: JSON.stringify({
          spaceId,
          status: 'current',
          title,
          body: { representation: 'storage', value: storage }
        })
      }),
      'Create posture report'
    );
  }
  return {
    id: page.id,
    title: 'Executive Compliance Posture Report',
    pageTitle: page.title || title,
    url: pageWebUrl(siteUrl, page),
    updated
  };
}

function buildPostureStorage(posture) {
  const rows = posture.issues.map((issue) => (
    `<tr><td>${escapeHtml(issue.key)}</td><td>${escapeHtml(issue.summary)}</td><td>${escapeHtml(issue.status)}</td><td>${escapeHtml(issue.priority)}</td><td>${escapeHtml(issue.domain)}</td><td>${escapeHtml(issue.threatId)}</td><td>${escapeHtml(issue.score)} / 100 ${escapeHtml(issue.label)}</td></tr>`
  )).join('');
  return [
    '<h1>Executive Compliance Posture Report</h1>',
    `<p><strong>Project:</strong> ${escapeHtml(posture.projectKey)}</p>`,
    `<p><strong>Open work items scanned:</strong> ${escapeHtml(posture.scanned)} (most recently created, status category not Done).</p>`,
    `<p><strong>Average posture score:</strong> ${escapeHtml(posture.averageScore)} / 100 — ${escapeHtml(posture.averageLabel)}. This average includes mitigated work items.</p>`,
    `<p><strong>Not mitigated:</strong> ${escapeHtml(posture.scanned - ((posture.lifecycle && posture.lifecycle.mitigated) || 0))} of ${escapeHtml(posture.scanned)}.</p>`,
    `<p><strong>Critical:</strong> ${escapeHtml(posture.criticalCount)}. <strong>High:</strong> ${escapeHtml(posture.highCount)}.</p>`,
    `<p><strong>Domains:</strong> Healthcare ${escapeHtml(posture.domains.healthcare)}, FinTech ${escapeHtml(posture.domains.fintech)}, SOC 2 ${escapeHtml(posture.domains.soc2)}.</p>`,
    '<h2>Work items</h2>',
    '<table><tbody><tr><th>Key</th><th>Summary</th><th>Status</th><th>Priority</th><th>Domain</th><th>Threat</th><th>Risk</th></tr>',
    rows || '<tr><td colspan="7">No open work items were returned.</td></tr>',
    '</tbody></table>',
    '<p>Generated by Aegis Auditor. Posture uses the CVSS base score plus live sub-task status categories. Creating a ticket does not mark the finding mitigated.</p>'
  ].join('');
}

/** Plain-text result for Rovo Chat. Rovo renders the returned string. */
export function formatAnalysisForRovo(context) {
  const risk = context.risk || {};
  const threat = context.vulnerability.cveId || context.vulnerability.threatId;
  const lines = [
    `AegisAudit assessment for ${context.issue.key}: ${context.issue.summary}`,
    `Domain: ${context.classification.domainLabel}.`,
    `Threat: ${threat} ${context.vulnerability.cvssSeverity} ${context.vulnerability.cvssScore} (source: ${context.vulnerability.source}).`,
    context.vulnerability.description,
    `Risk score: ${risk.current} / 100 — ${risk.lifecycle} (${risk.label}). ${risk.breakdown}. NVD ${risk.nvd}.`,
    `System owner: ${context.owner.displayName} via ${context.owner.source}.`,
    `Security reviewer: ${context.reviewer.displayName} via ${context.reviewer.source}.`,
    `Contributors: ${context.contributors.map((person) => person.displayName).join(', ') || 'none visible'}.`,
    `Non-compliant controls: ${context.compliance.nonCompliantCount}.`,
    ...context.compliance.controls.map((control) => `- ${control.framework} ${control.control}: ${control.status}. ${control.gap}`)
  ];
  if (context.notes.length) {
    lines.push(`Notes: ${context.notes.join(' ')}`);
  }
  return lines.join('\n');
}

export function formatPostureForRovo(result) {
  const posture = result.posture;
  const lines = [
    `Executive compliance posture for ${posture.projectKey}.`,
    `Scanned ${posture.scanned} parent work items. Average posture score ${posture.averageScore} / 100 — ${posture.averageLabel}. This average includes mitigated work items.`,
    `Critical ${posture.criticalCount}, high ${posture.highCount}. Healthcare ${posture.domains.healthcare}, FinTech ${posture.domains.fintech}, SOC 2 ${posture.domains.soc2}.`,
    ...posture.issues.map((issue) => `${issue.key} ${issue.score}/100 ${issue.label} ${issue.domain} ${issue.threatId}: ${issue.summary}`),
    result.report && result.report.url
      ? `Executive Compliance Posture Report: ${result.report.url}`
      : 'The Confluence page did not return a link.'
  ];
  return lines.join('\n');
}

export function formatSubtasksForRovo(result) {
  const lines = result.subtasks.map((subtask) => {
    const state = subtask.created ? 'created' : 'already present';
    return `${subtask.key}: ${subtask.summary} (${state})${subtask.url ? ` ${subtask.url}` : ''}`;
  });
  if (result.notes.length) {
    lines.push(result.notes.join(' '));
  }
  return lines.join('\n');
}

export function formatReportForRovo(report) {
  return [
    `Published ${report.title}.`,
    report.url ? `Open the report: ${report.url}` : 'The page was written, but no web link was returned.',
    ...(report.notes || [])
  ].join('\n');
}
