/**
 * MCP context layer for AegisAudit.
 *
 * Forge does not host a standalone MCP server inside an app. This module is
 * the tools/list catalog and the tools/call dispatcher in the Model Context
 * Protocol shape. The issue panel, the Rovo actions, and the project posture
 * scan all enrich context through `handleMcpRequest` before they write to
 * Jira or Confluence.
 *
 * Vulnerability lookup talks to the public NVD CVE API. Control text, the
 * remediation plan, and the risk score stay local: they are stable policy
 * logic and must not depend on a paid GRC product or an API key.
 */

import { fetch } from '@forge/api';

/** Public NVD CVE 2.0 endpoint. Egress is allow-listed in manifest.yml. */
const NVD_CVE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

/**
 * NVD throttles anonymous clients. Every outbound call races this timeout
 * and then serves a domain-specific fallback so the audit still finishes.
 */
const NVD_TIMEOUT_MS = 6000;

/** Used only when the work item text actually contains this identifier. */
export const DEMO_CVE_ID = 'CVE-2024-3094';

const CVE_ID_PATTERN = /\bCVE-\d{4}-\d{4,}\b/i;

/** Terms the autonomous audit is allowed to send to NVD keywordSearch. */
const TECHNICAL_TERMS = ['oauth', 'sql', 'api', 'encryption', 'auth'];

const HEALTHCARE_KEYWORDS = ['patient', 'phi', 'ehr', 'hipaa', 'medical', 'clinic'];
const FINTECH_KEYWORDS = ['payment', 'oauth', 'token', 'transaction', 'bank', 'pci', 'card', 'ledger'];

export const mcpToolDefinitions = [
  {
    name: 'classify_work_item',
    description:
      'Detect the compliance domain, any explicit CVE id, and technical keywords from a Jira summary and description.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Plain text of the work item summary and description.' }
      },
      required: ['text']
    }
  },
  {
    name: 'lookup_nvd_cve',
    description:
      'Fetch one CVE from the NIST National Vulnerability Database. Falls back if NVD rate-limits or times out. Does not assume CVE-2024-3094.',
    inputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string' },
        domain: { type: 'string', description: 'healthcare, fintech, or soc2. Used only for the fallback payload.' }
      },
      required: ['cveId']
    }
  },
  {
    name: 'search_nvd_keywords',
    description:
      'Search NVD by keyword when the work item does not name a CVE. Requests resultsPerPage=3 and keeps the highest CVSS hit.',
    inputSchema: {
      type: 'object',
      properties: {
        keywords: { type: 'array', items: { type: 'string' } },
        domain: { type: 'string' }
      }
    }
  },
  {
    name: 'lookup_soc2_hipaa_controls',
    description:
      'Map a threat and a detected domain to SOC 2 Type II, PCI-DSS 4.0, and HIPAA Security Rule control gaps.',
    inputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string' },
        threatId: { type: 'string' },
        severity: { type: 'string' },
        domain: { type: 'string' },
        component: { type: 'string' },
        terms: { type: 'array', items: { type: 'string' } }
      }
    }
  },
  {
    name: 'plan_remediation',
    description:
      'Build two remediation sub-task blueprints from the domain, the technical terms, and the threat. CVE-2024-3094 wording is used only when that CVE is the threat.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string' },
        terms: { type: 'array', items: { type: 'string' } },
        cveId: { type: 'string' },
        threatId: { type: 'string' }
      }
    }
  },
  {
    name: 'calculate_posture_score',
    description:
      'Deterministic posture score from a real CVSS base score, the compliance domain, and remediation sub-task status categories. Creating a ticket is not mitigation.',
    inputSchema: {
      type: 'object',
      properties: {
        cvssScore: { type: 'number' },
        domain: { type: 'string' },
        subtaskStatuses: {
          type: 'array',
          items: { type: 'string' },
          description: 'Jira statusCategory keys: new, indeterminate, done.'
        }
      },
      required: ['cvssScore']
    }
  }
];

/** Tools a public unauthenticated caller is allowed to invoke. */
export const PUBLIC_MCP_TOOLS = [
  'lookup_cve_metadata',
  'evaluate_compliance_controls',
  'calculate_posture_score'
];

/**
 * JSON-RPC-style MCP entry point.
 * Methods: tools/list, tools/call ({ name, arguments }).
 */
export async function handleMcpRequest(request) {
  if (!request || typeof request.method !== 'string') {
    throw new Error('MCP request is missing a method.');
  }

  if (request.method === 'tools/list') {
    return { tools: mcpToolDefinitions };
  }

  if (request.method === 'tools/call') {
    const name = request.params && request.params.name;
    const args = (request.params && request.params.arguments) || {};
    const structuredContent = await dispatchMcpTool(name, args);
    return {
      content: [{ type: 'text', text: JSON.stringify(structuredContent) }],
      structuredContent
    };
  }

  throw new Error(`Unsupported MCP method: ${request.method}`);
}

export async function dispatchMcpTool(name, args) {
  switch (name) {
    case 'classify_work_item':
      return classifyIssueText(args.text);
    case 'lookup_nvd_cve':
      return lookupNvdCve(args);
    case 'search_nvd_keywords':
      return searchNvdKeywords(args);
    case 'lookup_soc2_hipaa_controls':
    case 'evaluate_compliance_controls':
      return lookupComplianceControls(args);
    case 'plan_remediation':
      return { tasks: buildRemediationPlan(args) };
    case 'score_compliance_risk':
    case 'calculate_posture_score':
      return calculatePostureScore(args);
    case 'lookup_cve_metadata':
      return args.cveId
        ? lookupNvdCve(args)
        : searchNvdKeywords(args);
    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

function normalizeCveId(value) {
  if (typeof value === 'string' && CVE_ID_PATTERN.test(value.trim())) {
    return value.trim().toUpperCase().match(CVE_ID_PATTERN)[0];
  }
  return null;
}

function countKeywords(text, keywords) {
  const haystack = text.toLowerCase();
  return keywords.filter((keyword) => new RegExp(`\\b${keyword}\\b`, 'i').test(haystack));
}

/**
 * Read the work item the way an auditor would: domain first, then an explicit
 * CVE, then a short keyword list for NVD. Nothing here defaults to the
 * xz / CVE-2024-3094 demo.
 */
export function classifyIssueText(text) {
  const source = typeof text === 'string' ? text : '';
  const healthcareHits = countKeywords(source, HEALTHCARE_KEYWORDS);
  const fintechHits = countKeywords(source, FINTECH_KEYWORDS);
  let domain = 'soc2';
  let domainLabel = 'SOC 2 Type II';
  if (healthcareHits.length > fintechHits.length && healthcareHits.length > 0) {
    domain = 'healthcare';
    domainLabel = 'Healthcare / HIPAA';
  } else if (fintechHits.length > 0) {
    domain = 'fintech';
    domainLabel = 'FinTech / PCI-DSS & SOC 2';
  }

  const cveMatch = source.match(CVE_ID_PATTERN);
  const terms = countKeywords(source, TECHNICAL_TERMS);

  return {
    domain,
    domainLabel,
    cveId: cveMatch ? cveMatch[0].toUpperCase() : null,
    terms,
    healthcareHits,
    fintechHits
  };
}

const NVD_HEADERS = {
  Accept: 'application/json',
  'User-Agent': 'AegisAudit/1.0 (Atlassian Forge Codegeist demo)'
};

async function fetchNvd(url) {
  const response = await fetch(url, {
    method: 'GET',
    headers: NVD_HEADERS,
    signal: AbortSignal.timeout(NVD_TIMEOUT_MS)
  });
  if (!response.ok) {
    throw new Error(`NVD returned HTTP ${response.status}`);
  }
  return response.json();
}

function nvdFailureReason(error) {
  if (error && error.name === 'TimeoutError') {
    return `NVD did not respond within ${NVD_TIMEOUT_MS}ms`;
  }
  return (error && error.message) || 'NVD request failed';
}

export async function lookupNvdCve(args = {}) {
  const cveId = normalizeCveId(args.cveId);
  const domain = normalizeDomain(args.domain);
  if (!cveId) {
    return domainFallback(domain, 'No explicit CVE id was provided.');
  }

  const url = `${NVD_CVE_URL}?cveId=${encodeURIComponent(cveId)}`;
  try {
    const payload = await fetchNvd(url);
    const cve = payload
      && Array.isArray(payload.vulnerabilities)
      && payload.vulnerabilities[0]
      && payload.vulnerabilities[0].cve;
    const parsed = cve ? parseCveRecord(cve, cveId) : null;
    if (!parsed) {
      throw new Error('NVD response did not include a CVE record');
    }
    return { ...parsed, origin: 'explicit-cve' };
  } catch (error) {
    const reason = nvdFailureReason(error);
    console.warn(`AegisAudit NVD CVE lookup fell back: ${reason}`);
    const known = knownCveFallback(cveId, reason);
    if (known) {
      return { ...known, origin: 'fallback' };
    }
    return { ...domainFallback(domain, reason), cveId, threatId: cveId, origin: 'fallback' };
  }
}

/**
 * Keyword path used when the work item does not name a CVE.
 * The query string matches the public CVE 2.0 contract:
 * keywordSearch plus resultsPerPage=3.
 */
export async function searchNvdKeywords(args = {}) {
  const domain = normalizeDomain(args.domain);
  const keywords = (Array.isArray(args.keywords) ? args.keywords : [])
    .map((keyword) => String(keyword).toLowerCase().trim())
    .filter((keyword) => TECHNICAL_TERMS.includes(keyword));
  const keywordSearch = (keywords.length ? keywords : defaultKeywords(domain)).slice(0, 3).join(' ');
  const url = `${NVD_CVE_URL}?keywordSearch=${encodeURIComponent(keywordSearch)}&resultsPerPage=3`;

  try {
    const payload = await fetchNvd(url);
    const vulnerabilities = payload && Array.isArray(payload.vulnerabilities)
      ? payload.vulnerabilities
      : [];
    const ranked = vulnerabilities
      .slice(0, 3)
      .map((entry) => entry && parseCveRecord(entry.cve, null))
      .filter(Boolean)
      .sort((left, right) => (right.cvssScore || 0) - (left.cvssScore || 0));
    if (!ranked[0]) {
      throw new Error('NVD keyword search returned no CVE records');
    }
    return {
      ...ranked[0],
      origin: 'keyword-search',
      keywordSearch,
      matchCount: ranked.length
    };
  } catch (error) {
    const reason = nvdFailureReason(error);
    console.warn(`AegisAudit NVD keyword search fell back: ${reason}`);
    return {
      ...domainFallback(domain, reason),
      origin: 'fallback',
      keywordSearch
    };
  }
}

function defaultKeywords(domain) {
  if (domain === 'healthcare') {
    return ['auth'];
  }
  if (domain === 'fintech') {
    return ['oauth'];
  }
  return ['auth'];
}

function normalizeDomain(value) {
  const key = String(value || '').trim().toLowerCase().replace(/[\s_-]+/g, '');
  if (key === 'healthcare' || key === 'hipaa' || key === 'phi' || key === 'ehr') {
    return 'healthcare';
  }
  if (key === 'fintech' || key === 'pci' || key === 'pcidss' || key === 'payment') {
    return 'fintech';
  }
  return 'soc2';
}

function parseCveRecord(cve, fallbackId) {
  if (!cve) {
    return null;
  }
  const english = Array.isArray(cve.descriptions)
    ? cve.descriptions.find((entry) => entry.lang === 'en')
    : null;
  const metric = pickCvssMetric(cve.metrics);
  const references = Array.isArray(cve.references)
    ? cve.references.slice(0, 5).map((reference) => reference.url).filter(Boolean)
    : [];
  return {
    source: 'nvd',
    fallback: false,
    fallbackReason: null,
    cveId: cve.id || fallbackId,
    threatId: cve.id || fallbackId,
    published: cve.published || null,
    lastModified: cve.lastModified || null,
    description: (english && english.value) || 'No English description was published.',
    cvssScore: metric ? metric.baseScore : null,
    cvssSeverity: metric ? metric.baseSeverity : 'UNKNOWN',
    cvssVector: metric ? metric.vectorString : null,
    references
  };
}

function pickCvssMetric(metrics) {
  if (!metrics) {
    return null;
  }
  const groups = [metrics.cvssMetricV31, metrics.cvssMetricV30, metrics.cvssMetricV2];
  for (const group of groups) {
    if (Array.isArray(group) && group[0] && group[0].cvssData) {
      return group[0].cvssData;
    }
  }
  return null;
}

/**
 * Offline record for the sample supply-chain CVE. Callers must only land
 * here when the work item text (or an explicit lookup) names CVE-2024-3094.
 */
/**
 * Deterministic table used only when NVD times out or returns no record.
 * Scores and vectors match the published CVSS v3.1 base metrics for these
 * two CVEs. They are not a substitute for a live NVD response.
 */
const KNOWN_CVE_FALLBACKS = {
  'CVE-2024-3094': {
    published: '2024-03-29T00:00:00.000',
    description:
      'Malicious code was discovered in the upstream tarballs of xz/liblzma 5.6.0 and 5.6.1. The backdoor targets the SSH authentication path during the build.',
    cvssScore: 10,
    cvssSeverity: 'CRITICAL',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2024-3094']
  },
  'CVE-2023-34362': {
    published: '2023-06-02T00:00:00.000',
    description:
      'A SQL injection vulnerability in Progress MOVEit Transfer allows an unauthenticated attacker to access and modify the database.',
    cvssScore: 9.8,
    cvssSeverity: 'CRITICAL',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2023-34362']
  }
};

function knownCveFallback(cveId, reason) {
  const known = KNOWN_CVE_FALLBACKS[cveId];
  if (!known) {
    return null;
  }
  return {
    source: 'fallback',
    fallback: true,
    fallbackReason: reason,
    cveId,
    threatId: cveId,
    lastModified: null,
    ...known
  };
}

/**
 * Domain fallback used when NVD is unavailable and the work item did not
 * name CVE-2024-3094. These records describe the control failure. They do
 * not invent an NVD CVE id.
 */
/** Domain fallback for callers that must not wait on NVD, such as the project scan. */
export function fallbackThreat(domain, reason) {
  return { ...domainFallback(domain, reason), origin: 'fallback' };
}

/** Offline CVE record. Live NVD always wins when the caller can wait for it. */
export function offlineVulnerability(cveId, domain, reason) {
  const known = knownCveFallback(cveId, reason);
  if (known) {
    return { ...known, origin: 'fallback' };
  }
  const domainRecord = domainFallback(domain, reason);
  return {
    ...domainRecord,
    cveId: cveId || null,
    threatId: cveId || domainRecord.threatId,
    origin: 'fallback'
  };
}

function domainFallback(domain, reason) {
  if (domain === 'healthcare') {
    return {
      source: 'fallback',
      fallback: true,
      fallbackReason: reason,
      cveId: null,
      threatId: 'HIPAA-PHI-ACCESS',
      published: null,
      lastModified: null,
      description:
        'The work item describes a healthcare workflow, but NVD did not return a CVE in time. Treat PHI access, audit logging, and transmission integrity as unmitigated until a vulnerability id is confirmed.',
      cvssScore: 7.6,
      cvssSeverity: 'HIGH',
      cvssVector: null,
      references: []
    };
  }
  if (domain === 'fintech') {
    return {
      source: 'fallback',
      fallback: true,
      fallbackReason: reason,
      cveId: null,
      threatId: 'PCI-TOKEN-REPLAY',
      published: null,
      lastModified: null,
      description:
        'The work item describes a payment or token flow, but NVD did not return a CVE in time. Treat cardholder authentication material as exposed until the vulnerable component is patched and production secrets are rotated.',
      cvssScore: 9.1,
      cvssSeverity: 'CRITICAL',
      cvssVector: null,
      references: []
    };
  }
  return {
    source: 'fallback',
    fallback: true,
    fallbackReason: reason,
    cveId: null,
    threatId: 'SOC2-LOGICAL-ACCESS',
    published: null,
    lastModified: null,
    description:
      'No explicit CVE was found and NVD did not return a keyword match in time. The default SOC 2 Type II review treats logical access and change management as open gaps.',
    cvssScore: 6.5,
    cvssSeverity: 'MEDIUM',
    cvssVector: null,
    references: []
  };
}

function componentFor(domain, terms) {
  if (terms && terms.includes('sql')) {
    return 'Database query path';
  }
  if (terms && terms.includes('encryption')) {
    return 'Encryption and key-management path';
  }
  if (terms && (terms.includes('oauth') || terms.includes('auth'))) {
    return 'Authentication middleware';
  }
  if (terms && terms.includes('api')) {
    return 'Public API surface';
  }
  if (domain === 'healthcare') {
    return 'EHR and PHI workflow';
  }
  if (domain === 'fintech') {
    return 'Payment and token path';
  }
  return 'In-scope production system';
}

/**
 * Control gaps follow the detected domain. A critical or high finding fails
 * five preventive controls. The posture score itself comes from CVSS and
 * sub-task status categories, not from this control count.
 */
export function lookupComplianceControls(args = {}) {
  const domain = normalizeDomain(args.domain);
  const severity = typeof args.severity === 'string' ? args.severity.toUpperCase() : 'HIGH';
  const terms = Array.isArray(args.terms) ? args.terms : [];
  const component = typeof args.component === 'string' && args.component.trim()
    ? args.component.trim()
    : componentFor(domain, terms);
  const threatId = args.cveId || args.threatId || 'UNSCOPED-THREAT';
  const failed = severity === 'CRITICAL' || severity === 'HIGH' || severity === 'MEDIUM';
  const status = failed ? 'Non-compliant' : 'Needs review';
  const controls = controlsForDomain(domain, { status, component, threatId, terms });
  const nonCompliant = controls.filter((control) => control.status === 'Non-compliant').length;

  return {
    cveId: args.cveId || null,
    threatId,
    severity,
    domain,
    component,
    terms,
    frameworks: frameworksFor(domain),
    nonCompliantCount: nonCompliant,
    controls
  };
}

function frameworksFor(domain) {
  if (domain === 'healthcare') {
    return ['HIPAA Security Rule', 'SOC 2 Type II'];
  }
  if (domain === 'fintech') {
    return ['PCI-DSS 4.0', 'SOC 2 Type II'];
  }
  return ['SOC 2 Type II'];
}

function anomalyGap(context) {
  const terms = Array.isArray(context.terms) ? context.terms.map((term) => String(term).toLowerCase()) : [];
  const threat = context.threatId || 'the finding';
  const component = context.component || 'the in-scope system';
  const termText = terms.length ? terms.join(', ') : 'none';
  const tokenReplay = terms.some((term) => term === 'token' || term === 'oauth' || term.includes('replay'));
  if (tokenReplay) {
    return `The incident is tracked manually on ${component}. Token replay for ${threat} is not a distinct alert. Terms: ${termText}.`;
  }
  return `${component} is tracked manually. ${threat} is not a distinct alert. Terms: ${termText}.`;
}

function controlsForDomain(domain, context) {
  const gap = (control) => `${context.component} is not evidenced against ${control}. Threat ${context.threatId}. Terms: ${context.terms.join(', ') || 'none'}.`;
  if (domain === 'healthcare') {
    return [
      control('HIPAA Security Rule', '164.312(a)(1) Access control', context.status, gap('unique PHI access')),
      control('HIPAA Security Rule', '164.312(b) Audit controls', context.status, gap('EHR access logging')),
      control('HIPAA Security Rule', '164.312(c)(1) Integrity', context.status, gap('record integrity')),
      control('HIPAA Security Rule', '164.312(e)(1) Transmission security', context.status, gap('PHI in transit')),
      control('HIPAA Security Rule', '164.514(d) Minimum necessary', context.status, gap('minimum necessary PHI')),
      control('SOC 2 Type II', 'CC7.2 Anomaly detection', 'Partial', 'Detection exists as a Jira work item. Automated PHI-access alerts are not evidenced.')
    ];
  }
  if (domain === 'fintech') {
    return [
      control('PCI-DSS 4.0', '6.3.3 Known vulnerabilities', context.status, gap('the cardholder data path')),
      control('PCI-DSS 4.0', '8.3.1 Strong authentication', context.status, gap('payment authentication')),
      control('PCI-DSS 4.0', '3.6 Cryptographic key management', context.status, gap('production key rotation')),
      control('SOC 2 Type II', 'CC6.1 Logical access', context.status, gap('logical access to payment systems')),
      control('SOC 2 Type II', 'CC6.6 Boundary protection', context.status, gap('the payment trust boundary')),
      control('SOC 2 Type II', 'CC7.2 Anomaly detection', 'Partial', anomalyGap(context))
    ];
  }
  return [
    control('SOC 2 Type II', 'CC6.1 Logical access', context.status, gap('logical access')),
    control('SOC 2 Type II', 'CC6.6 Boundary protection', context.status, gap('system boundaries')),
    control('SOC 2 Type II', 'CC6.7 Restriction of access', context.status, gap('privileged operations')),
    control('SOC 2 Type II', 'CC7.2 Anomaly detection', 'Partial', 'Monitoring is manual. A control-failure alert is not evidenced.'),
    control('SOC 2 Type II', 'CC8.1 Change management', context.status, gap('change management')),
    control('SOC 2 Type II', 'CC9.2 Vendor and business risk', context.status, gap('dependency risk'))
  ];
}

function control(framework, name, status, gap) {
  return {
    framework,
    control: name,
    status,
    gap
  };
}

/**
 * Two sub-tasks, chosen from the work item rather than a fixed FinTech script.
 * The xz remediation text is reserved for CVE-2024-3094.
 */
export function buildRemediationPlan(args = {}) {
  const domain = normalizeDomain(args.domain);
  const terms = Array.isArray(args.terms) ? args.terms : [];
  const threatId = args.cveId || args.threatId || 'UNSCOPED-THREAT';
  const xz = threatId === DEMO_CVE_ID;

  if (terms.includes('sql')) {
    return [
      task('Parameterize Query Paths', `Replace string-built queries on ${threatId} with parameterized statements and add a regression test that rejects the reported payload.`),
      task('Restrict Database Privileges', `Remove standing write privileges from the application account associated with ${threatId} and record the PCI or SOC 2 evidence.`)
    ];
  }
  if (terms.includes('encryption')) {
    return [
      task('Rotate Encryption Keys', `Rotate keys that protect data referenced by ${threatId} and re-encrypt active secrets.`),
      task('Enforce TLS and Cipher Policy', `Disable obsolete ciphers on the path described by ${threatId} and attach the scan output to the work item.`)
    ];
  }
  if (terms.includes('api') && !terms.includes('oauth') && !terms.includes('auth')) {
    return [
      task('Lock Down Public API Routes', `Require authorization on every route implicated by ${threatId} and remove unauthenticated debug surfaces.`),
      task('Add Rate Limits and AuthZ Checks', `Add per-client limits and object-level authorization checks for ${threatId}.`)
    ];
  }
  if (terms.includes('oauth') || terms.includes('token') || terms.includes('auth')) {
    return [
      task(
        'Patch Auth Middleware',
        xz
          ? 'Remove the compromised xz/liblzma dependency from the payment gateway build, reject replayed OAuth refresh tokens with a one-time jti, and block that artifact from production.'
          : `Patch the authentication middleware so ${threatId} cannot be replayed. Bind each credential to a one-time identifier.`
      ),
      task(
        'Rotate Production Keys',
        xz
          ? 'Rotate OAuth signing keys, client secrets, and webhook secrets. Revoke refresh tokens issued before the rotation.'
          : `Rotate signing keys and client secrets that pre-date ${threatId}, and revoke sessions issued before the rotation.`
      )
    ];
  }
  if (domain === 'healthcare') {
    return [
      task('Restrict PHI Access', `Limit ${threatId} to workforce roles that need the affected patient records and remove shared break-glass accounts.`),
      task('Enable EHR Audit Logging', `Turn on access audit logs for the EHR path cited by ${threatId} and retain them for the HIPAA documentation window.`)
    ];
  }
  if (domain === 'fintech') {
    return [
      task('Patch Payment Auth Path', `Patch the payment component implicated by ${threatId} before the next production promotion.`),
      task('Rotate Production Keys', `Rotate payment keys and tokens issued before ${threatId} was contained.`)
    ];
  }
  return [
    task('Review Logical Access', `Recertify accounts that can change the system implicated by ${threatId} and remove unused privileged access.`),
    task('Close Change-Management Gap', `Require a vulnerability review on the change path for ${threatId} before the next deploy.`)
  ];
}

function task(summary, detail) {
  return { summary, detail };
}

/**
 * Explainable posture score. Auditors can recompute it without an LLM.
 *
 * basePosture = clamp(round(100 - CVSS * 8), 10, 75)
 *   CVSS 10.0 -> 20. CVSS 9.8 -> 22. CVSS 7.6 -> 39.
 * Healthcare and FinTech subtract 5 because PHI and payment data raise
 * inherent criticality. SOC 2 with no PHI or payment signal adjusts by 0.
 *
 * Sub-task progress uses Jira statusCategory, not the mere existence of a ticket:
 *   no sub-tasks            -> OPEN, bonus +0
 *   all still To Do (new)   -> REMEDIATION PLANNED, bonus +8
 *   some In Progress or Done -> IN PROGRESS, bonus round(8 + ratio * 32)
 *   all Done                -> MITIGATED, score forced into 85-95
 */
export function calculatePostureScore(args = {}) {
  const parsed = Number(args.cvssScore);
  const safeCvss = Number.isFinite(parsed) ? Math.max(0, Math.min(10, parsed)) : 5;
  const basePosture = clamp(Math.round(100 - safeCvss * 8), 10, 75);
  const domain = normalizeDomain(args.domain);
  const domainAdjustment = domain === 'healthcare' || domain === 'fintech' ? -5 : 0;
  const statuses = normalizeStatuses(args.subtaskStatuses);
  const total = statuses.length;
  const doneCount = statuses.filter((status) => status === 'done').length;
  const activeCount = statuses.filter((status) => status === 'indeterminate').length;

  let lifecycle = 'OPEN';
  let progressBonus = 0;
  if (total === 0) {
    lifecycle = 'OPEN';
  } else if (doneCount === total) {
    lifecycle = 'MITIGATED';
  } else if (doneCount === 0 && activeCount === 0) {
    lifecycle = 'REMEDIATION PLANNED';
    progressBonus = 8;
  } else {
    lifecycle = 'IN PROGRESS';
    const ratio = (doneCount + activeCount * 0.5) / total;
    progressBonus = Math.round(8 + ratio * 32);
  }

  let current = clamp(basePosture + domainAdjustment + progressBonus, 0, 100);
  if (lifecycle === 'MITIGATED') {
    current = clamp(Math.round(95 - safeCvss), 85, 95);
    progressBonus = current - basePosture - domainAdjustment;
  }

  const severity = lifecycle === 'MITIGATED'
    ? 'MITIGATED'
    : (safeCvss >= 9 ? 'CRITICAL' : safeCvss >= 7 ? 'HIGH' : 'MODERATE');
  const domainName = domain === 'healthcare' ? 'Healthcare' : domain === 'fintech' ? 'FinTech' : 'SOC 2';
  const signedDomain = `${domainAdjustment >= 0 ? '+' : ''}${domainAdjustment}`;

  return {
    cvss: safeCvss,
    basePosture,
    domain,
    domainAdjustment,
    progressBonus,
    doneCount,
    total,
    lifecycle,
    severity,
    current,
    label: severity,
    breakdown: `CVSS ${safeCvss.toFixed(1)} Base: ${basePosture} | Sub-task Progress (${doneCount}/${total} Done): +${progressBonus} | Domain: ${domainName} (${signedDomain})`
  };
}

export function hasComplianceSignal(classification) {
  if (!classification) {
    return false;
  }
  return Boolean(classification.cveId)
    || (classification.terms && classification.terms.length > 0)
    || (classification.healthcareHits && classification.healthcareHits.length > 0)
    || (classification.fintechHits && classification.fintechHits.length > 0);
}

function normalizeStatuses(value) {
  const list = Array.isArray(value)
    ? value
    : String(value || '').split(',').map((part) => part.trim()).filter(Boolean);
  return list.map((status) => {
    const key = String(status || '').toLowerCase();
    if (key === 'done') {
      return 'done';
    }
    if (key === 'indeterminate' || key === 'in progress' || key === 'in-progress') {
      return 'indeterminate';
    }
    return 'new';
  });
}

/** @deprecated name kept so older call sites can be found. Prefer calculatePostureScore. */
export function computeRiskScore(args = {}) {
  return calculatePostureScore(args);
}

/** Keep value inside [min, max]. Callers pass the value first. */
function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}
