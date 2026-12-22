/**
 * Recursive plain-text extractor for Jira Cloud REST v3 descriptions.
 *
 * Jira stores rich text as Atlassian Document Format (ADF), a JSON tree.
 * Keyword detection only works if every node is walked. A string description
 * (older payloads, or a field that is already flattened) is returned as-is.
 * The same helper is used by the issue panel, the product trigger, the
 * project page, and the Rovo project scan so PHI, PCI, OAuth, and CVE ids
 * are not missed just because they sit inside a bullet or a heading.
 */

export function adfToPlainText(node) {
  if (node == null) {
    return '';
  }
  if (typeof node === 'string') {
    return node;
  }
  if (typeof node === 'number' || typeof node === 'boolean') {
    return String(node);
  }
  if (Array.isArray(node)) {
    return node.map((child) => adfToPlainText(child)).join('');
  }
  if (typeof node !== 'object') {
    return '';
  }

  if (node.type === 'text') {
    return node.text || '';
  }
  if (node.type === 'hardBreak') {
    return '\n';
  }
  if (node.type === 'mention') {
    return (node.attrs && (node.attrs.text || node.attrs.displayName)) || '';
  }
  if (node.type === 'emoji') {
    return (node.attrs && (node.attrs.shortName || node.attrs.text)) || '';
  }
  if (node.type === 'status' || node.type === 'inlineCard' || node.type === 'date') {
    return (node.attrs && (node.attrs.text || node.attrs.url || node.attrs.timestamp)) || '';
  }

  const children = Array.isArray(node.content)
    ? node.content.map((child) => adfToPlainText(child)).join('')
    : '';

  if (
    node.type === 'paragraph'
    || node.type === 'heading'
    || node.type === 'listItem'
    || node.type === 'blockquote'
    || node.type === 'codeBlock'
    || node.type === 'panel'
    || node.type === 'tableRow'
  ) {
    return `${children}\n`;
  }
  if (node.type === 'tableCell' || node.type === 'tableHeader') {
    return `${children} `;
  }
  return children;
}
