/**
 * Project page: executive posture, demo seeder, and the public MCP card.
 *
 * UI Kit only. DynamicTable is the table component Forge actually ships.
 * The scan button reuses the same project-compliance backend as the Rovo
 * action, including the Confluence report. The public webtrigger URL is
 * shown so a judge can curl it; that endpoint does not read tenant data.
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
import { invoke, router, view as forgeView } from '@forge/bridge';

const FRAMEWORKS = ['SOC 2 Type II', 'PCI-DSS 4.0', 'HIPAA Security Rule'];

const App = () => {
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [view, setView] = useState(null);
  const [report, setReport] = useState(null);
  const [seedNote, setSeedNote] = useState(null);
  const [siteUrl, setSiteUrl] = useState('');

  const load = async () => {
    setBusy('load');
    setError(null);
    try {
      const response = await invoke('loadPosture');
      if (!response || response.ok === false) {
        setError((response && response.error) || 'The posture page could not load.');
      } else {
        setView(response);
      }
    } catch (invokeError) {
      setError((invokeError && invokeError.message) || 'The posture page could not load.');
    } finally {
      setBusy(null);
    }
  };

  useEffect(() => {
    load();
    forgeView.getContext().then((ctx) => {
      const origin = ctx && ctx.siteUrl ? String(ctx.siteUrl).replace(/\/$/, '').replace(/\/jira$/, '') : '';
      setSiteUrl(origin);
    }).catch(() => {
      setSiteUrl('');
    });
  }, []);

  const openIssue = (issueKey) => {
    const target = siteUrl ? `${siteUrl}/browse/${issueKey}` : `/browse/${issueKey}`;
    router.open(target);
  };

  const publish = async () => {
    setBusy('publish');
    setError(null);
    try {
      const response = await invoke('publishPosture');
      if (!response || response.ok === false) {
        setError((response && response.error) || 'The executive report was not published.');
      } else {
        setReport(response.report);
        setView((current) => ({ ...(current || {}), posture: response.posture }));
      }
    } catch (invokeError) {
      setError((invokeError && invokeError.message) || 'The executive report was not published.');
    } finally {
      setBusy(null);
    }
  };

  const seed = async () => {
    setBusy('seed');
    setError(null);
    try {
      const response = await invoke('seedWorkspace');
      if (!response || response.ok === false) {
        setError((response && response.error) || 'The demo workspace was not seeded.');
      } else {
        const pages = (response.pages || []).map((page) => page.title).join(', ');
        setSeedNote(response.createdIssues
          ? `Created ${(response.issues || []).join(', ')}. Specs: ${pages}.`
          : `Seed issues already exist (${(response.issues || []).join(', ')}). Specs checked: ${pages}.`);
        await load();
      }
    } catch (invokeError) {
      setError((invokeError && invokeError.message) || 'The demo workspace was not seeded.');
    } finally {
      setBusy(null);
    }
  };

  const posture = view && view.posture;
  const issues = (posture && posture.issues) || [];
  const lifecycle = (posture && posture.lifecycle) || {};

  return (
    <Box padding="space.200">
      <Stack space="space.200">
        <Heading size="large">AegisAudit Posture</Heading>
        <Text>
          {`Project ${view && view.projectKey ? view.projectKey : ''}. Scores come from CVSS and live sub-task statuses. Creating a ticket does not mark a finding mitigated.`}
        </Text>
        <Inline space="space.100">
          <Button appearance="primary" onClick={publish} isDisabled={Boolean(busy)}>
            Scan Project & Publish Executive Report
          </Button>
          <Button appearance="default" onClick={seed} isDisabled={Boolean(busy)}>
            Seed Demo Workspace
          </Button>
        </Inline>
        {busy && <Text>Working. Project scans read up to 50 work items and call NVD for at most four explicit CVEs.</Text>}
        {error && (
          <SectionMessage title="AegisAudit could not finish" appearance="error">
            <Text>{error}</Text>
          </SectionMessage>
        )}
        {report && report.url && (
          <SectionMessage title="Executive report published" appearance="success">
            <Link href={report.url}>Open the Executive Compliance Posture Report</Link>
          </SectionMessage>
        )}
        {seedNote && (
          <SectionMessage title="Demo workspace" appearance="information">
            <Text>{seedNote}</Text>
          </SectionMessage>
        )}
        <Heading size="medium">KPI summary</Heading>
        <Inline space="space.100" alignBlock="center">
          <Badge appearance="primary">{`Average ${posture ? posture.averageScore : '—'}`}</Badge>
          <Badge appearance="removed">{`Open critical/high ${(posture ? posture.criticalCount : 0) + (posture ? posture.highCount : 0)}`}</Badge>
          <Badge appearance="default">{`Planned ${lifecycle.planned || 0}`}</Badge>
          <Badge appearance="primary">{`In progress ${lifecycle.inProgress || 0}`}</Badge>
          <Badge appearance="added">{`Mitigated ${lifecycle.mitigated || 0}`}</Badge>
        </Inline>
        <Heading size="medium">Framework compliance</Heading>
        <DynamicTable
          head={{ cells: [
            { key: 'framework', content: 'Framework' },
            { key: 'impacted', content: 'Impacted issues' },
            { key: 'controls', content: 'Non-compliant controls' }
          ] }}
          rows={FRAMEWORKS.map((framework) => {
            const matched = issues.filter((issue) => (issue.controls || []).some((control) => sameFramework(control.framework, framework)));
            const controls = [...new Set(matched.flatMap((issue) => (issue.controls || [])
              .filter((control) => sameFramework(control.framework, framework) && control.status === 'Non-compliant')
              .map((control) => control.control)))].slice(0, 6);
            return {
              key: framework,
              cells: [
                { key: 'framework', content: framework },
                { key: 'impacted', content: String(matched.length) },
                { key: 'controls', content: controls.join(', ') || 'None in this scan' }
              ]
            };
          })}
        />
        <Heading size="medium">Portfolio risk</Heading>
        <DynamicTable
          head={{ cells: [
            { key: 'key', content: 'Issue' },
            { key: 'summary', content: 'Summary' },
            { key: 'domain', content: 'Domain' },
            { key: 'threat', content: 'Threat' },
            { key: 'cvss', content: 'CVSS' },
            { key: 'score', content: 'Posture' },
            { key: 'life', content: 'Lifecycle' },
            { key: 'owner', content: 'System owner' },
            { key: 'reviewer', content: 'Security reviewer' }
          ] }}
          rows={issues.map((issue) => ({
            key: issue.key,
            cells: [
              { key: 'key', content: <Button appearance="subtle" onClick={() => openIssue(issue.key)}>{issue.key}</Button> },
              { key: 'summary', content: issue.summary },
              { key: 'domain', content: issue.domainLabel || issue.domain },
              { key: 'threat', content: `${issue.threatId || ''} (${issue.nvd || 'FALLBACK'})` },
              { key: 'cvss', content: issue.cvss != null ? String(issue.cvss) : '' },
              { key: 'score', content: issue.score != null ? String(issue.score) : '' },
              { key: 'life', content: issue.lifecycle || '' },
              { key: 'owner', content: `${issue.owner || 'Unassigned'} (${sourceLabel(issue.ownerSource)})` },
              { key: 'reviewer', content: `${issue.reviewer || 'Unassigned'} (${sourceLabel(issue.reviewerSource)})` }
            ]
          }))}
        />
        <Heading size="medium">Autonomous trigger feed</Heading>
        {(!view || !view.feed || view.feed.length === 0) && <Text>No autonomous triage has been recorded on this site yet.</Text>}
        {(view && view.feed ? view.feed : []).map((entry) => (
          <Text key={`${entry.issueKey}-${entry.at}`}>{`${entry.at || ''} ${entry.issueKey || ''} — ${entry.action || ''}`}</Text>
        ))}
        <Heading size="medium">MCP server and live tool trace</Heading>
        <SectionMessage title="Public tools are stateless" appearance="information">
          <Text>{view && view.security}</Text>
        </SectionMessage>
        {view && view.webtriggerUrl ? (
          <Link href={view.webtriggerUrl}>{view.webtriggerUrl}</Link>
        ) : (
          <Text>No webtrigger URL yet. After install, run forge webtrigger create -f mcp-server -s YOUR_SITE -p jira -e development</Text>
        )}
        <DynamicTable
          head={{ cells: [
            { key: 'at', content: 'When' },
            { key: 'tool', content: 'Tool' },
            { key: 'args', content: 'Args' },
            { key: 'source', content: 'Source' },
            { key: 'ms', content: 'ms' }
          ] }}
          rows={(view && view.trace ? view.trace : []).map((entry, index) => ({
            key: `${entry.at}-${index}`,
            cells: [
              { key: 'at', content: entry.at || '' },
              { key: 'tool', content: entry.tool || '' },
              { key: 'args', content: entry.args || '' },
              { key: 'source', content: entry.source || '' },
              { key: 'ms', content: entry.latencyMs != null ? String(entry.latencyMs) : '' }
            ]
          }))}
        />
      </Stack>
    </Box>
  );
};

function sameFramework(left, right) {
  return String(left || '').trim().toLowerCase() === String(right || '').trim().toLowerCase();
}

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
    case 'confluence-keyword':
      return 'Confluence Keyword Match';
    default:
      return source || 'Fallback';
  }
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
