/**
 * Forge function entry points.
 *
 * Rovo calls the three action handlers directly. The issue panel calls
 * `handler`, which is a resolver map produced by @forge/resolver. Both paths
 * share auditService.js, so the chat demo and the one-click panel demo
 * cannot drift apart.
 */

import Resolver from '@forge/resolver';
import { webTrigger } from '@forge/api';
import {
  resolveAuditTarget,
  gatherAuditContext,
  createRemediationSubtasks as createSubtasks,
  publishAuditReport as publishReport,
  runIssueAudit,
  syncIssueView,
  postAuditEvidence,
  auditProjectCompliance,
  formatAnalysisForRovo,
  formatSubtasksForRovo,
  formatReportForRovo,
  formatPostureForRovo
} from './auditService';
import { handleIssueCreated } from './trigger';
import { handleMcpHttp } from './mcpHttp';
import { readTriggerFeed, readMcpTrace } from './storage';
import { seedDemoWorkspace } from './seed';

function actionContext(payload, context) {
  return resolveAuditTarget(payload || {}, context || {});
}

export async function analyzeComplianceRisk(payload, context) {
  const target = actionContext(payload, context);
  const analysis = await gatherAuditContext(target, { seedScenario: false });
  return formatAnalysisForRovo(analysis);
}

export async function createRemediationSubtasks(payload, context) {
  const target = actionContext(payload, context);
  const result = await createSubtasks(target);
  return formatSubtasksForRovo(result);
}

export async function publishAuditReport(payload, context) {
  const target = actionContext(payload, context);
  const report = await publishReport(target);
  return formatReportForRovo(report);
}

export async function autoTriage(event, context) {
  return handleIssueCreated(event, context);
}

export async function mcpWebtrigger(request) {
  return handleMcpHttp(request);
}

export async function auditProjectComplianceAction(payload, context) {
  const target = actionContext(payload, context);
  if (payload && payload.projectKey) {
    target.projectKey = String(payload.projectKey).trim().toUpperCase();
  }
  const result = await auditProjectCompliance(target);
  return formatPostureForRovo(result);
}

const resolver = new Resolver();

/**
 * Invoked by the issue panel button through `@forge/bridge` invoke('runAudit').
 * The resolver returns a normal object on failure as well, so the panel can
 * render a SectionMessage instead of an uncaught invoke error.
 */
resolver.define('runAudit', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    if (!target.issueKey) {
      return {
        ok: false,
        error: 'Open AegisAudit from a Jira work item to run the audit.'
      };
    }
    const mode = request.payload && request.payload.mode;
    const result = await runIssueAudit(target, { seedScenario: mode === 'sample' });
    return {
      ok: true,
      mode: mode === 'sample' ? 'sample' : 'autonomous',
      ...result
    };
  } catch (error) {
    console.error('AegisAudit runAudit failed', error);
    return {
      ok: false,
      error: (error && error.message) || 'The audit could not be completed.'
    };
  }
});

resolver.define('syncIssue', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    if (!target.issueKey) {
      return { ok: true, synced: false };
    }
    const view = await syncIssueView(target);
    return { ok: true, ...view };
  } catch (error) {
    console.error('AegisAudit syncIssue failed', error);
    return { ok: false, error: error.message || 'Could not refresh the work item.' };
  }
});

resolver.define('postAuditEvidence', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    const comment = await postAuditEvidence(target, (request.payload && request.payload.evidence) || {});
    return { ok: true, comment };
  } catch (error) {
    console.error('AegisAudit postAuditEvidence failed', error);
    return {
      ok: false,
      error: (error && error.message) || 'The attestation comment could not be posted.'
    };
  }
});

export const handler = resolver.getDefinitions();

const postureResolver = new Resolver();

postureResolver.define('loadPosture', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    const projectKey = target.projectKey;
    let webtriggerUrl = null;
    try {
      webtriggerUrl = await webTrigger.getUrl('mcp-server');
    } catch (error) {
      webtriggerUrl = null;
    }
    const scan = projectKey
      ? await auditProjectCompliance(target, { maxResults: 50, includeDone: true, publish: false })
      : { posture: null, report: null };
    return {
      ok: true,
      projectKey,
      posture: scan.posture,
      feed: await readTriggerFeed(),
      trace: await readMcpTrace(),
      webtriggerUrl,
      security: 'The public webtrigger exposes only stateless NVD, control, and scoring tools. It does not read tenant Jira or Confluence data.'
    };
  } catch (error) {
    console.error('AegisAudit loadPosture failed', error);
    return { ok: false, error: error.message || 'The posture page could not load.' };
  }
});

postureResolver.define('publishPosture', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    if (!target.projectKey) {
      return { ok: false, error: 'Open this page from a Jira project.' };
    }
    const scan = await auditProjectCompliance(target, { maxResults: 50, includeDone: true, publish: true });
    return { ok: true, posture: scan.posture, report: scan.report };
  } catch (error) {
    console.error('AegisAudit publishPosture failed', error);
    return { ok: false, error: error.message || 'The executive report was not published.' };
  }
});

postureResolver.define('seedWorkspace', async (request) => {
  try {
    const target = resolveAuditTarget({}, request.context);
    if (!target.projectKey) {
      return { ok: false, error: 'Open this page from a Jira project.' };
    }
    const seeded = await seedDemoWorkspace(target.projectKey);
    return { ok: true, ...seeded };
  } catch (error) {
    console.error('AegisAudit seed failed', error);
    return { ok: false, error: error.message || 'The demo workspace was not seeded.' };
  }
});

export const postureHandler = postureResolver.getDefinitions();
