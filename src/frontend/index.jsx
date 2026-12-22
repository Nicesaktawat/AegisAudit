/**
 * Jira issue panel UI.
 *
 * UI Kit only renders components exported by `@forge/react`. This panel stays
 * on the set Forge bundles cleanly for an issue panel: Stack, Inline, Box,
 * Button, SectionMessage, Badge, DynamicTable, Heading, and Text.
 * `useState` is a hook, not a component. `invoke` calls the resolver; the
 * browser never holds a Jira token.
 */

import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  DynamicTable,
  Heading,
  Inline,
  Link,
  SectionMessage,
  Stack,
  Text
} from '@forge/react';
import { invoke } from '@forge/bridge';

const App = () => {
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);
  const [comment, setComment] = useState(null);

  useEffect(() => {
    let cancelled = false;
    invoke('syncIssue').then((response) => {
      if (cancelled || !response || response.ok === false || !response.synced) {
        return;
      }
      setResult({ ...response, mode: 'sync' });
    }).catch(() => {
      // A failed refresh leaves the panel ready for a manual audit.
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const runAudit = async (mode) => {
    setBusy(mode);
    setError(null);
    setComment(null);
    try {
      const response = await invoke('runAudit', { mode });
      if (!response || response.ok === false) {
        setResult(null);
        setError((response && response.error) || 'The audit could not be completed.');
      } else {
        setResult(response);
      }
    } catch (invokeError) {
      setResult(null);
      setError((invokeError && invokeError.message) || 'The audit could not be completed.');
    } finally {
      setBusy(null);
    }
  };

  const postEvidence = async () => {
    if (!result || !result.analysis) {
      setError('Run an audit before posting evidence.');
      return;
    }
    const analysis = result.analysis;
    const risk = analysis.risk || {};
    const vulnerability = analysis.vulnerability || {};
    setBusy('comment');
    setError(null);
    try {
      const response = await invoke('postAuditEvidence', {
        evidence: {
          domainLabel: analysis.classification && analysis.classification.domainLabel,
          threatId: vulnerability.cveId || vulnerability.threatId,
          riskScore: risk.current,
          riskLabel: risk.label,
          lifecycle: risk.lifecycle,
          breakdown: risk.breakdown,
          nvd: risk.nvd,
          frameworks: ((analysis.compliance && analysis.compliance.frameworks) || []).join(', '),
          owner: analysis.owner && analysis.owner.displayName,
          reviewer: analysis.reviewer && analysis.reviewer.displayName,
          reportUrl: result.report && result.report.url
        }
      });
      if (!response || response.ok === false) {
        setError((response && response.error) || 'The attestation comment could not be posted.');
      } else {
        setComment(response.comment);
      }
    } catch (invokeError) {
      setError((invokeError && invokeError.message) || 'The attestation comment could not be posted.');
    } finally {
      setBusy(null);
    }
  };

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Heading size="medium">AegisAudit</Heading>
        <Text>
          Autonomous security and compliance audit. The primary action reads this work item.
          The sample action loads a FinTech breach for a blank ticket.
        </Text>
        <Inline space="space.100" alignBlock="center">
          <Badge appearance="added">SOC 2</Badge>
          <Badge appearance="primary">PCI-DSS</Badge>
          <Badge appearance="important">HIPAA</Badge>
        </Inline>
        <Button appearance="primary" onClick={() => runAudit('autonomous')} isDisabled={Boolean(busy)}>
          Run Autonomous Compliance Audit
        </Button>
        <Button appearance="default" onClick={() => runAudit('sample')} isDisabled={Boolean(busy)}>
          Load Sample FinTech Breach
        </Button>
        {busy && busy !== 'comment' && (
          <Text>Running the audit. Reading the work item, NVD, Teamwork Graph, then filing sub-tasks and the Confluence report.</Text>
        )}
        {busy === 'comment' && <Text>Posting the compliance attestation to the work item comments.</Text>}
        {error && (
          <SectionMessage title="Audit did not finish" appearance="error">
            <Text>{error}</Text>
          </SectionMessage>
        )}
        {result && (
          <AuditResult
            result={result}
            onPostEvidence={postEvidence}
            posting={busy === 'comment'}
            comment={comment}
          />
        )}
      </Stack>
    </Box>
  );
};

function sourceLabel(source) {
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
    default:
      return source || 'Fallback';
  }
}

function riskAppearance(label) {
  if (label === 'CRITICAL') {
    return 'removed';
  }
  if (label === 'HIGH') {
    return 'important';
  }
  if (label === 'MITIGATED') {
    return 'added';
  }
  return 'primary';
}

const AuditResult = ({ result, onPostEvidence, posting, comment }) => {
  const analysis = result.analysis || {};
  const vulnerability = analysis.vulnerability || {};
  const classification = analysis.classification || {};
  const owner = analysis.owner || {};
  const reviewer = analysis.reviewer || {};
  const risk = analysis.risk || {};
  const controls = (analysis.compliance && analysis.compliance.controls) || [];
  const contributors = analysis.contributors || [];
  const specs = analysis.specs || [];
  const subtasks = result.subtasks || [];
  const report = result.report;
  const notes = result.notes || [];
  const threatId = vulnerability.cveId || vulnerability.threatId || 'Unscoped';

  const rows = controls.map((control) => ({
    key: `${control.framework}-${control.control}`,
    cells: [
      { key: 'framework', content: control.framework },
      { key: 'control', content: control.control },
      { key: 'status', content: control.status },
      { key: 'gap', content: control.gap }
    ]
  }));

  return (
    <Stack space="space.200">
      <SectionMessage
        title={result.mode === 'sample' ? 'Sample FinTech breach loaded' : 'Autonomous audit complete'}
        appearance={report && report.url ? 'success' : 'warning'}
      >
        <Text>
          {analysis.issue ? `${analysis.issue.key}: ${analysis.issue.summary}` : 'Work item read.'}
        </Text>
      </SectionMessage>
      <Heading size="medium">{`${risk.current != null ? risk.current : '—'} / 100 — ${risk.lifecycle || risk.label || 'UNKNOWN'}`}</Heading>
      <Inline space="space.100" alignBlock="center">
        <Badge appearance={riskAppearance(risk.label)}>{risk.label || 'UNKNOWN'}</Badge>
        <Badge appearance="default">{classification.domainLabel || 'SOC 2 Type II'}</Badge>
        <Badge appearance={risk.nvd === 'LIVE' ? 'added' : 'default'}>{risk.nvd === 'LIVE' ? 'NVD LIVE' : 'NVD FALLBACK'}</Badge>
      </Inline>
      <Text>{risk.breakdown || 'Score breakdown appears after the work item is scored.'}</Text>
      <Inline space="space.100" alignBlock="center">
        <Badge appearance={vulnerability.cvssSeverity === 'CRITICAL' || vulnerability.cvssSeverity === 'HIGH' ? 'removed' : 'primary'}>
          {`${threatId} ${vulnerability.cvssSeverity || ''} ${vulnerability.cvssScore != null ? vulnerability.cvssScore : ''}`}
        </Badge>
      </Inline>
      <Text>{vulnerability.description}</Text>
      <Heading size="small">Control gaps</Heading>
      <DynamicTable
        head={{
          cells: [
            { key: 'framework', content: 'Framework' },
            { key: 'control', content: 'Control' },
            { key: 'status', content: 'Status' },
            { key: 'gap', content: 'Gap' }
          ]
        }}
        rows={rows}
      />
      <Heading size="small">System owner and security reviewer</Heading>
      <Text>{`System owner: ${owner.displayName || 'Unassigned'} (${sourceLabel(owner.source)})`}</Text>
      <Text>{`Security reviewer: ${reviewer.displayName || 'Unassigned'} (${sourceLabel(reviewer.source)})`}</Text>
      <Text>
        {`Recent contributors: ${contributors.length ? contributors.map((person) => person.displayName).join(', ') : 'None visible on this site'}`}
      </Text>
      <Heading size="small">Related Confluence specs</Heading>
      {specs.length === 0 && <Text>No architecture page was visible. The report still publishes.</Text>}
      {specs.map((page) => (
        <Inline key={page.title} space="space.100" alignBlock="center">
          {page.url ? <Link href={page.url}>{page.title}</Link> : <Text>{page.title}</Text>}
          <Text>{`— ${sourceLabel(page.source || 'confluence-keyword')}`}</Text>
        </Inline>
      ))}
      <Heading size="small">Remediation sub-tasks</Heading>
      {subtasks.length === 0 && <Text>Sub-tasks were not created. See the note below.</Text>}
      {subtasks.map((subtask) => (
        <Inline key={subtask.key} space="space.100" alignBlock="center">
          {subtask.url ? <Link href={subtask.url}>{subtask.key}</Link> : <Text>{subtask.key}</Text>}
          <Text>{`— ${subtask.summary}${subtask.created ? '' : ' (already on this work item)'}`}</Text>
        </Inline>
      ))}
      <Heading size="small">SOC2 & Security Incident Audit Report</Heading>
      {report && report.url ? (
        <SectionMessage title="Report published" appearance="success">
          <Link href={report.url}>Open SOC2 & Security Incident Audit Report</Link>
        </SectionMessage>
      ) : (
        <SectionMessage title="Report was not published" appearance="warning">
          <Text>Confluence did not return a page link. The note below has the product error.</Text>
        </SectionMessage>
      )}
      <Button appearance="default" onClick={onPostEvidence} isDisabled={posting}>
        Post Audit Evidence to Jira Comments
      </Button>
      {comment && (
        <SectionMessage title="Evidence posted" appearance="success">
          <Text>{`Comment ${comment.id} recorded at ${comment.created}.`}</Text>
        </SectionMessage>
      )}
      {notes.length > 0 && (
        <SectionMessage title="Fallback notes" appearance="warning">
          {notes.map((note) => (
            <Text key={note}>{note}</Text>
          ))}
        </SectionMessage>
      )}
      <Text>
        {`Context enriched by MCP tools: ${(analysis.mcpToolsUsed || []).join(', ') || 'none'}.`}
      </Text>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
