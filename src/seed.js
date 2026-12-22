/**
 * Idempotent demo workspace for an empty developer site.
 *
 * Parents and sub-tasks carry aegis-seed (so a second click finds the
 * parents) and aegis-seed-skip (so auto-triage ignores the create events).
 * Sub-tasks are moved with the project's own transitions after create.
 * The trigger also ignores these labels, so it never comments on a seed
 * parent or moves a seeded Done / To Do sub-task.
 */

import api, { route } from '@forge/api';
import { adfToPlainText } from './adf';

const JSON_HEADERS = {
  Accept: 'application/json',
  'Content-Type': 'application/json'
};

const PAGES = [
  {
    title: 'Payment Gateway OAuth Spec',
    body: '<h1>Payment Gateway OAuth Spec</h1><p>Architecture for the payment gateway OAuth token flow, PCI-DSS authentication, and refresh-token replay controls.</p>'
  },
  {
    title: 'HIPAA PHI Encryption Standard',
    body: '<h1>HIPAA PHI Encryption Standard</h1><p>Encryption and access standard for EHR patient PHI, clinic audit logs, and HIPAA transmission security.</p>'
  },
  {
    title: 'SOC 2 Change Management Policy',
    body: '<h1>SOC 2 Change Management Policy</h1><p>SOC 2 Type II change management and logical access review for production dependency updates.</p>'
  }
];

const PARENTS = [
  {
    summary: '[Aegis Seed] FinTech payment gateway OAuth token replay CVE-2024-3094',
    description: 'Critical open FinTech incident. Payment gateway OAuth token replay. CVE-2024-3094. PCI cardholder authentication is exposed.',
    subtasks: []
  },
  {
    summary: '[Aegis Seed] Clinic EHR PHI exposure CVE-2023-34362',
    description: 'Critical open healthcare incident. Patient PHI in the clinic EHR may be exposed. HIPAA. CVE-2023-34362.',
    subtasks: []
  },
  {
    summary: '[Aegis Seed] OAuth refresh token rotation in progress',
    description: 'FinTech OAuth token remediation is underway for the payment authentication middleware.',
    subtasks: [
      { summary: 'Patch Auth Middleware', done: true },
      { summary: 'Rotate Production Keys', done: false }
    ]
  },
  {
    summary: '[Aegis Seed] TLS cipher rotation completed',
    description: 'Encryption and TLS cipher remediation for the payment-adjacent API is complete.',
    subtasks: [
      { summary: 'Rotate Encryption Keys', done: true },
      { summary: 'Enforce TLS and Cipher Policy', done: true }
    ]
  },
  {
    summary: '[Aegis Seed] SOC 2 dependency change review',
    description: 'General SOC 2 change-management review for a production dependency upgrade.',
    subtasks: []
  }
];

async function readJson(response, label) {
  const text = await response.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch (error) {
      body = { raw: text };
    }
  }
  if (!response.ok) {
    const detail = (body && body.message) || text || response.status;
    throw new Error(`${label} failed (${response.status}): ${detail}`);
  }
  return body || {};
}

function adf(text) {
  return {
    type: 'doc',
    version: 1,
    content: [{ type: 'paragraph', content: [{ type: 'text', text }] }]
  };
}

async function findSpace() {
  const body = await readJson(
    await api.asUser().requestConfluence(route`/wiki/api/v2/spaces?limit=25`),
    'List spaces'
  );
  const spaces = (body.results || []).filter((space) => space.type !== 'personal');
  const pool = spaces.length ? spaces : (body.results || []);
  if (!pool.length) {
    throw new Error('No Confluence space is visible, so the spec pages were not created.');
  }
  return pool[0];
}

async function ensurePage(space, page) {
  const existing = await readJson(
    await api.asUser().requestConfluence(route`/wiki/api/v2/pages?space-id=${String(space.id)}&title=${page.title}&limit=5`),
    'Look up spec page'
  );
  const found = (existing.results || []).find((item) => item.title === page.title);
  if (found) {
    return { title: page.title, created: false };
  }
  await readJson(
    await api.asUser().requestConfluence(route`/wiki/api/v2/pages`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        spaceId: String(space.id),
        status: 'current',
        title: page.title,
        body: { representation: 'storage', value: page.body }
      })
    }),
    `Create ${page.title}`
  );
  return { title: page.title, created: true };
}

async function issueTypes(projectKey) {
  const body = await readJson(
    await api.asUser().requestJira(route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`),
    'Load issue types'
  );
  const types = body.issueTypes || body.values || [];
  const subtask = types.find((type) => type.subtask === true || type.hierarchyLevel === -1);
  const parent = types.find((type) => type.name === 'Task' && !type.subtask)
    || types.find((type) => !type.subtask && type.hierarchyLevel !== -1);
  if (!parent || !subtask) {
    throw new Error(`Project ${projectKey} needs a standard issue type and a sub-task type to seed the workspace.`);
  }
  return { parent, subtask };
}

async function transition(issueKey, category) {
  const listed = await readJson(
    await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/transitions`),
    'List transitions'
  );
  const transitions = listed.transitions || [];
  const match = transitions.find((item) => item.to && item.to.statusCategory && item.to.statusCategory.key === category)
    || transitions.find((item) => category === 'done' && /done/i.test(item.name));
  if (!match) {
    return false;
  }
  await readJson(
    await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/transitions`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ transition: { id: match.id } })
    }),
    `Transition ${issueKey}`
  );
  return true;
}

async function moveToDone(issueKey) {
  const direct = await transition(issueKey, 'done');
  if (direct) {
    return true;
  }
  await transition(issueKey, 'indeterminate');
  return transition(issueKey, 'done');
}

async function createIssue(projectKey, typeId, fields) {
  const body = await readJson(
    await api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        fields: {
          project: { key: projectKey },
          issuetype: { id: typeId },
          ...fields
        }
      })
    }),
    'Create issue'
  );
  return body.key;
}

export async function seedDemoWorkspace(projectKey) {
  const found = await readJson(
    await api.asUser().requestJira(route`/rest/api/3/search/jql`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        jql: `project = ${projectKey} AND labels = aegis-seed ORDER BY created ASC`,
        maxResults: 10,
        fields: ['summary']
      })
    }),
    'Find seeded issues'
  );
  const existing = found.issues || [];
  const space = await findSpace();
  const pages = [];
  for (const page of PAGES) {
    pages.push(await ensurePage(space, page));
  }
  if (existing.length >= PARENTS.length) {
    return {
      createdIssues: false,
      issues: existing.map((issue) => issue.key),
      pages
    };
  }

  const types = await issueTypes(projectKey);
  const created = [];
  for (const parent of PARENTS) {
    const already = existing.find((issue) => issue.fields && issue.fields.summary === parent.summary);
    if (already) {
      created.push(already.key);
      continue;
    }
    const key = await createIssue(projectKey, types.parent.id, {
      summary: parent.summary,
      description: adf(parent.description),
      labels: ['aegis-seed', 'aegis-seed-skip']
    });
    created.push(key);
    for (const child of parent.subtasks) {
      const childKey = await createIssue(projectKey, types.subtask.id, {
        parent: { key },
        summary: child.summary,
        description: adf(`${child.summary} for ${key}. ${adfToPlainText(parent.description)}`),
        labels: ['aegis-seed', 'aegis-seed-skip']
      });
      if (child.done) {
        await moveToDone(childKey);
      }
    }
  }
  return { createdIssues: true, issues: created, pages };
}
