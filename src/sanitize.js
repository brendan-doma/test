const ALLOWED_TAGS = new Set([
  'a', 'b', 'blockquote', 'br', 'code', 'em', 'i', 'li', 'ol',
  'p', 'pre', 'strong', 'ul',
]);

const VOID_TAGS = new Set(['br']);

const ALLOWED_ATTRIBUTES = {
  a: new Set(['href', 'title']),
};

const URL_ATTRIBUTES = new Set(['href']);

const ALLOWED_URL_SCHEMES = new Set(['http', 'https', 'mailto']);

const DROP_WITH_CONTENT = new Set([
  'script', 'style', 'iframe', 'object', 'embed', 'noscript', 'template', 'textarea', 'title', 'svg', 'math',
]);

const TOKEN_PATTERN = /<!--[\s\S]*?(?:-->|$)|<\/?[a-zA-Z][a-zA-Z0-9-]*(?:[^>"']|"[^"]*"|'[^']*')*>|[^<]+|</g;

const TAG_PATTERN = /^<(\/?)([a-zA-Z][a-zA-Z0-9-]*)([\s\S]*)>$/;

const ATTRIBUTE_PATTERN = /([^\s"'>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function escapeText(text) {
  return text.replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function escapeAttribute(value) {
  return value.replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function decodeNumericEntities(value) {
  return value
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#([0-9]+);?/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&colon;/gi, ':');
}

function isSafeUrl(value) {
  const normalized = decodeNumericEntities(value).replace(/[\u0000-\u0020\u007f-\u009f]/g, '');
  const schemeMatch = normalized.match(/^([^\/?#]*?):/);
  if (!schemeMatch) {
    return true;
  }
  return ALLOWED_URL_SCHEMES.has(schemeMatch[1].toLowerCase());
}

function parseAttributes(source) {
  const attributes = [];
  for (const match of source.matchAll(ATTRIBUTE_PATTERN)) {
    const name = match[1].toLowerCase();
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    attributes.push({ name, value });
  }
  return attributes;
}

function renderAllowedAttributes(tag, source) {
  const allowed = ALLOWED_ATTRIBUTES[tag];
  if (!allowed) {
    return '';
  }

  let rendered = '';
  for (const { name, value } of parseAttributes(source)) {
    if (!allowed.has(name)) {
      continue;
    }
    if (URL_ATTRIBUTES.has(name) && !isSafeUrl(value)) {
      continue;
    }
    rendered += ` ${name}="${escapeAttribute(value)}"`;
  }
  return rendered;
}

export function sanitizeHtml(input) {
  const html = input == null ? '' : String(input);
  let output = '';
  let skipping = null;

  for (const token of html.match(TOKEN_PATTERN) ?? []) {
    if (token.startsWith('<!--')) {
      continue;
    }

    const tagMatch = token.startsWith('<') && token.length > 1 ? token.match(TAG_PATTERN) : null;
    if (!tagMatch) {
      if (skipping === null) {
        output += token === '<' ? '&lt;' : escapeText(token);
      }
      continue;
    }

    const isClosing = tagMatch[1] === '/';
    const tag = tagMatch[2].toLowerCase();

    if (skipping !== null) {
      if (isClosing && tag === skipping) {
        skipping = null;
      }
      continue;
    }

    if (DROP_WITH_CONTENT.has(tag)) {
      if (!isClosing) {
        skipping = tag;
      }
      continue;
    }

    if (!ALLOWED_TAGS.has(tag)) {
      continue;
    }

    if (isClosing) {
      if (!VOID_TAGS.has(tag)) {
        output += `</${tag}>`;
      }
      continue;
    }

    const attributes = renderAllowedAttributes(tag, tagMatch[3]);
    output += `<${tag}${attributes}>`;
  }

  return output;
}

export default sanitizeHtml;
