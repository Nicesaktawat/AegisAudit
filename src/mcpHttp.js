/**
 * Public MCP endpoint.
 *
 * This webtrigger is unauthenticated so a judge can curl it. It therefore
 * exposes only stateless tools: NVD lookup, control evaluation, and the
 * posture formula. It does not accept an issue key and it does not call
 * Jira or Confluence. Tenant reads and writes stay on Rovo actions and the
 * Forge resolvers, which run with the user's Atlassian session.
 */

import { handleMcpRequest, PUBLIC_MCP_TOOLS, mcpToolDefinitions } from './mcpTools';
import { appendMcpTrace } from './storage';

/** Kept equal to package.json. Inlined so the webtrigger bundle does not read the filesystem. */
const APP_VERSION = '4.1.0';

const SECURITY = {
  boundary: 'This unauthenticated webtrigger exposes only stateless compliance tools (NVD metadata, control evaluation, and the posture formula). It does not read or write Jira or Confluence tenant data. Tenant operations stay on authenticated Rovo actions and Forge resolvers.',
  publicTools: PUBLIC_MCP_TOOLS
};

function publicDefinitions() {
  const aliases = [
    {
      name: 'lookup_cve_metadata',
      description: 'Fetch CVSS base score and vector for a CVE id, or search NVD by keyword. No tenant data.',
      inputSchema: {
        type: 'object',
        properties: {
          cveId: { type: 'string' },
          keywords: { type: 'array', items: { type: 'string' } },
          domain: { type: 'string' }
        }
      }
    },
    {
      name: 'evaluate_compliance_controls',
      description: 'Map a CVSS severity and domain to SOC 2, PCI-DSS, and HIPAA gaps. No tenant data.',
      inputSchema: {
        type: 'object',
        properties: {
          domain: { type: 'string' },
          severity: { type: 'string' },
          cveId: { type: 'string' },
          threatId: { type: 'string' },
          terms: { type: 'array', items: { type: 'string' } }
        }
      }
    }
  ];
  const score = mcpToolDefinitions.find((tool) => tool.name === 'calculate_posture_score');
  return [...aliases, score].filter(Boolean);
}

function metadataCard() {
  return {
    name: 'AegisAudit MCP',
    version: APP_VERSION,
    protocol: 'json-rpc-2.0',
    methods: ['initialize', 'tools/list', 'tools/call'],
    security: SECURITY,
    tools: publicDefinitions()
  };
}

function response(statusCode, payload) {
  return {
    statusCode,
    headers: {
      'Content-Type': ['application/json']
    },
    body: JSON.stringify(payload)
  };
}

function summarizeArgs(args) {
  if (!args || typeof args !== 'object') {
    return '';
  }
  const cve = args.cveId ? `cve=${args.cveId}` : '';
  const domain = args.domain ? `domain=${args.domain}` : '';
  const cvss = args.cvssScore != null ? `cvss=${args.cvssScore}` : '';
  const keywords = Array.isArray(args.keywords) ? `keywords=${args.keywords.slice(0, 3).join(',')}` : '';
  return [cve, domain, cvss, keywords].filter(Boolean).join(' ');
}

export async function handleMcpHttp(request) {
  const method = request && request.method ? String(request.method).toUpperCase() : 'GET';
  if (method === 'GET') {
    return response(200, metadataCard());
  }
  if (method !== 'POST') {
    return response(405, { error: 'Use GET for the metadata card or POST for JSON-RPC 2.0.' });
  }

  let message;
  try {
    message = JSON.parse((request && request.body) || '{}');
  } catch (error) {
    return response(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
  }

  const id = Object.prototype.hasOwnProperty.call(message, 'id') ? message.id : null;
  const rpcMethod = message.method;
  if (rpcMethod === 'initialize') {
    return response(200, {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'AegisAudit', version: APP_VERSION },
        security: SECURITY
      }
    });
  }

  if (rpcMethod === 'tools/list') {
    const started = Date.now();
    await appendMcpTrace({
      tool: 'tools/list',
      args: 'public catalog',
      source: 'LIVE',
      latencyMs: Date.now() - started,
      channel: 'webtrigger'
    });
    return response(200, {
      jsonrpc: '2.0',
      id,
      result: { tools: publicDefinitions(), security: SECURITY }
    });
  }

  if (rpcMethod === 'tools/call') {
    const name = message.params && message.params.name;
    const args = (message.params && message.params.arguments) || {};
    if (!PUBLIC_MCP_TOOLS.includes(name)) {
      return response(200, {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32602,
          message: `Tool ${name || '(missing)'} is not on the public MCP server. Tenant tools are available only to authenticated Rovo actions and Forge resolvers.`
        }
      });
    }
    const started = Date.now();
    try {
      const result = await handleMcpRequest({ method: 'tools/call', params: { name, arguments: args } });
      const structured = result.structuredContent || {};
      await appendMcpTrace({
        tool: name,
        args: summarizeArgs(args),
        source: structured.fallback ? 'FALLBACK' : 'LIVE',
        latencyMs: Date.now() - started,
        channel: 'webtrigger'
      });
      return response(200, { jsonrpc: '2.0', id, result });
    } catch (error) {
      await appendMcpTrace({
        tool: name,
        args: summarizeArgs(args),
        source: 'FALLBACK',
        latencyMs: Date.now() - started,
        channel: 'webtrigger'
      });
      return response(200, {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: error.message || 'Tool failed' }
      });
    }
  }

  return response(200, {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${rpcMethod}` }
  });
}
