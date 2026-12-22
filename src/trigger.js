/**
 * Autonomous triage for newly created Jira work items.
 *
 * The product trigger has no browser user, so Jira calls run as the app.
 * Sub-tasks are ignored so remediation tickets and seeded children cannot
 * retrigger it. Labels aegis-audited, aegis-seed, and aegis-seed-skip are
 * ignored, as is any summary that starts with "[Aegis Seed]". The trigger
 * never transitions an issue, so it cannot overwrite a seeded Done or
 * To Do status. A KVS lock makes a second delivery of the same key a no-op.
 */

import api, { route } from '@forge/api';
import { adfToPlainText } from './adf';
import {
  setRequestMode,
  gatherAuditContext,
  attributionLabel
} from './auditService';
import { classifyIssueText, hasComplianceSignal } from './mcpTools';
import {
  claimIssueAudit,
  completeIssueAudit,
  appendTriggerActivity,
  saveAuditRecord
} from './storage';

const JSON_HEADERS = {
  Accept: 'application/json',
  'Content-Type': 'application/json'
};

function eventIssue(event) {
  if (!event) {
    return null;
  }
  return event.issue || (event.payload && event.payload.issue) || null;
}

function domainLabelName(domain) {
  if (domain === 'healthcare') {
    return 'hipaa-phi';
  }
  if (domain === 'fintech') {
    return 'fintech-pci';
  }
  return 'soc2-type-ii';
}

function severityLabel(severity) {
  if (severity === 'CRITICAL') {
    return 'risk-critical';
  }
  if (severity === 'HIGH') {
    return 'risk-high';
  }
  return 'risk-moderate';
}

const SKIP_LABELS = ['aegis-audited', 'aegis-seed', 'aegis-seed-skip'];

function labelList(fields) {
  return (fields && fields.labels) || [];
}

function isSubtask(fields) {
  if (!fields) {
    return false;
  }
  const type = fields.issuetype;
  if (type && (type.subtask === true || type.hierarchyLevel === -1)) {
    return true;
  }
  return Boolean(fields.parent && (fields.parent.key || fields.parent.id));
}

function isSeedOrAudited(fields) {
  if (!fields) {
    return false;
  }
  const labels = labelList(fields);
  if (SKIP_LABELS.some((label) => labels.includes(label))) {
    return true;
  }
  const summary = typeof fields.summary === 'string' ? fields.summary : '';
  return summary.indexOf('[Aegis Seed]') === 0;
}

export async function handleIssueCreated(event, context) {
  const snapshot = eventIssue(event);
  const issueKey = snapshot && snapshot.key;
  if (!issueKey) {
    return { ignored: true, reason: 'no-issue' };
  }
  if (isSubtask(snapshot.fields)) {
    return { ignored: true, reason: 'subtask' };
  }
  if (isSeedOrAudited(snapshot.fields)) {
    return { ignored: true, reason: 'labeled' };
  }

  const claim = await claimIssueAudit(issueKey);
  if (!claim.claimed) {
    return { ignored: true, reason: claim.reason };
  }

  setRequestMode('app');
  try {
    const loaded = await api.asApp().requestJira(
      route`/rest/api/3/issue/${issueKey}?fields=summary,description,labels,issuetype,parent`
    );
    const issue = await loaded.json();
    if (isSubtask(issue.fields)) {
      await completeIssueAudit(issueKey);
      return { ignored: true, reason: 'subtask' };
    }
    if (isSeedOrAudited(issue.fields)) {
      await completeIssueAudit(issueKey);
      return { ignored: true, reason: 'labeled' };
    }

    const text = `${issue.fields.summary || ''}\n${adfToPlainText(issue.fields.description)}`;
    const classification = classifyIssueText(text);
    if (!hasComplianceSignal(classification)) {
      await completeIssueAudit(issueKey);
      await appendTriggerActivity({
        issueKey,
        action: 'Ignored. No healthcare, FinTech, CVE, or security keyword.',
        at: new Date().toISOString()
      });
      return { ignored: true, reason: 'no-signal' };
    }

    const cloudId = (context && context.cloudId) || (event && event.context && event.context.cloudId) || null;
    const analysis = await gatherAuditContext({ issueKey, cloudId }, { seedScenario: false });
    const labelsToAdd = [
      'aegis-audited',
      domainLabelName(classification.domain),
      severityLabel(analysis.risk.severity === 'MITIGATED' ? 'MODERATE' : analysis.risk.severity)
    ];
    await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
      method: 'PUT',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        update: {
          labels: labelsToAdd.map((label) => ({ add: label }))
        }
      })
    });

    const stamped = new Date().toISOString();
    const threat = analysis.vulnerability.cveId || analysis.vulnerability.threatId;
    await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({
        body: {
          type: 'doc',
          version: 1,
          content: [
            paragraph(`AegisAudit autonomous initial triage ${stamped}`),
            paragraph(`Domain: ${analysis.classification.domainLabel}. Threat: ${threat}. NVD ${analysis.risk.nvd}.`),
            paragraph(`${analysis.risk.current} / 100 — ${analysis.risk.lifecycle}. ${analysis.risk.breakdown}`),
            paragraph(`System owner: ${analysis.owner.displayName} (${attributionLabel(analysis.owner.source)}). Security reviewer: ${analysis.reviewer.displayName} (${attributionLabel(analysis.reviewer.source)}).`)
          ]
        }
      })
    });

    await saveAuditRecord({
      issueKey,
      summary: analysis.issue.summary,
      domain: analysis.classification.domain,
      domainLabel: analysis.classification.domainLabel,
      threatId: threat,
      cvssScore: analysis.vulnerability.cvssScore,
      cvssVector: analysis.vulnerability.cvssVector,
      nvd: analysis.risk.nvd,
      owner: analysis.owner.displayName,
      ownerSource: analysis.owner.source,
      reviewer: analysis.reviewer.displayName,
      reviewerSource: analysis.reviewer.source,
      plan: (analysis.remediationPlan || []).map((task) => task.summary),
      updatedAt: stamped
    });
    await completeIssueAudit(issueKey);
    await appendTriggerActivity({
      issueKey,
      action: `Triaged ${analysis.risk.lifecycle} ${analysis.risk.current}/100 ${threat} (${analysis.risk.nvd}).`,
      at: stamped
    });
    return { ignored: false, issueKey, score: analysis.risk.current };
  } catch (error) {
    console.error('AegisAudit auto triage failed', error);
    await appendTriggerActivity({
      issueKey,
      action: `Triage failed: ${error.message}`,
      at: new Date().toISOString()
    });
    throw error;
  } finally {
    setRequestMode('user');
  }
}

function paragraph(text) {
  return {
    type: 'paragraph',
    content: [{ type: 'text', text: String(text) }]
  };
}
