import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { sanitizeHtml } from '../src/sanitize.js';

describe('allowed markup', () => {
  test('keeps allowed formatting tags unchanged', () => {
    const input = '<p>Hello <b>bold</b> <em>em</em> <strong>strong</strong> <i>i</i></p>';
    assert.equal(sanitizeHtml(input), input);
  });

  test('keeps lists, code, and quotes', () => {
    const input = '<ul><li>one</li></ul><ol><li>two</li></ol><pre><code>x = 1</code></pre><blockquote>q</blockquote>';
    assert.equal(sanitizeHtml(input), input);
  });

  test('keeps br as a void element without a closing tag', () => {
    assert.equal(sanitizeHtml('a<br>b'), 'a<br>b');
    assert.equal(sanitizeHtml('a<br/>b'), 'a<br>b');
  });

  test('keeps plain text as-is', () => {
    assert.equal(sanitizeHtml('just some text'), 'just some text');
  });

  test('lowercases tag names', () => {
    assert.equal(sanitizeHtml('<P>Hi</P>'), '<p>Hi</p>');
  });
});

describe('links', () => {
  test('keeps href and title on anchors', () => {
    const input = '<a href="https://example.com/path?a=1&amp;b=2" title="Example">link</a>';
    assert.equal(sanitizeHtml(input), input);
  });

  test('allows http, https, mailto, and relative URLs', () => {
    assert.equal(sanitizeHtml('<a href="http://example.com">x</a>'), '<a href="http://example.com">x</a>');
    assert.equal(sanitizeHtml('<a href="mailto:me@example.com">x</a>'), '<a href="mailto:me@example.com">x</a>');
    assert.equal(sanitizeHtml('<a href="/docs/page">x</a>'), '<a href="/docs/page">x</a>');
    assert.equal(sanitizeHtml('<a href="#top">x</a>'), '<a href="#top">x</a>');
  });

  test('removes javascript: URLs', () => {
    assert.equal(sanitizeHtml('<a href="javascript:alert(1)">x</a>'), '<a>x</a>');
  });

  test('removes javascript: URLs regardless of case or whitespace', () => {
    assert.equal(sanitizeHtml('<a href="JaVaScRiPt:alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="  javascript:alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="java\tscript:alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="java\nscript:alert(1)">x</a>'), '<a>x</a>');
  });

  test('removes obfuscated javascript: URLs using character references', () => {
    assert.equal(sanitizeHtml('<a href="&#106;avascript:alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="&#x6A;avascript:alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="javascript&colon;alert(1)">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A;alert(1)">x</a>'), '<a>x</a>');
  });

  test('removes data: and vbscript: URLs', () => {
    assert.equal(sanitizeHtml('<a href="data:text/html,<script>alert(1)</script>">x</a>'), '<a>x</a>');
    assert.equal(sanitizeHtml('<a href="vbscript:msgbox(1)">x</a>'), '<a>x</a>');
  });
});

describe('dangerous content', () => {
  test('removes script tags and their contents', () => {
    assert.equal(sanitizeHtml('<p>ok</p><script>alert(1)</script>'), '<p>ok</p>');
  });

  test('removes script tags with attributes and mixed case', () => {
    assert.equal(sanitizeHtml('<SCRIPT type="text/javascript">alert(1)</SCRIPT>after'), 'after');
  });

  test('drops an unterminated script without leaking its body', () => {
    assert.equal(sanitizeHtml('<p>a</p><script>alert(1)'), '<p>a</p>');
  });

  test('removes style, iframe, and object contents', () => {
    assert.equal(sanitizeHtml('<style>p{color:red}</style>text'), 'text');
    assert.equal(sanitizeHtml('<iframe src="https://evil.example"></iframe>text'), 'text');
    assert.equal(sanitizeHtml('<object data="x.swf">fallback</object>text'), 'text');
  });

  test('removes event handler attributes', () => {
    assert.equal(
      sanitizeHtml('<a href="https://example.com" onclick="evil()">x</a>'),
      '<a href="https://example.com">x</a>',
    );
  });

  test('removes attributes that are not on the allowlist', () => {
    assert.equal(sanitizeHtml('<a href="https://example.com" style="color:red">x</a>'), '<a href="https://example.com">x</a>');
    assert.equal(sanitizeHtml('<a href="https://example.com" target="_blank">x</a>'), '<a href="https://example.com">x</a>');
    assert.equal(sanitizeHtml('<p onclick="evil()">x</p>'), '<p>x</p>');
  });

  test('drops unknown tags but keeps their text', () => {
    assert.equal(sanitizeHtml('<div>hi <img src="x.png" onerror="evil()"> there</div>'), 'hi  there');
  });

  test('does not reassemble a script tag split by a nested tag', () => {
    const output = sanitizeHtml('<scr<script>ipt>alert(1)</script>');
    assert.equal(output.includes('<script'), false);
    assert.equal(output.includes('<scr'), false);
  });
});

describe('text and escaping', () => {
  test('escapes stray less-than signs', () => {
    assert.equal(sanitizeHtml('1 < 2'), '1 &lt; 2');
  });

  test('escapes stray greater-than signs in text', () => {
    assert.equal(sanitizeHtml('2 > 1'), '2 &gt; 1');
  });

  test('preserves existing character references', () => {
    assert.equal(sanitizeHtml('Tom &amp; Jerry &lt;3'), 'Tom &amp; Jerry &lt;3');
  });

  test('escapes quotes and angle brackets inside attribute values', () => {
    assert.equal(sanitizeHtml('<a title="a>b">x</a>'), '<a title="a&gt;b">x</a>');
    assert.equal(sanitizeHtml(`<a title='say "hi"'>x</a>`), '<a title="say &quot;hi&quot;">x</a>');
  });

  test('removes HTML comments', () => {
    assert.equal(sanitizeHtml('a<!-- secret -->b'), 'ab');
  });

  test('drops an unterminated comment', () => {
    assert.equal(sanitizeHtml('a<!-- never closed'), 'a');
  });
});

describe('input handling', () => {
  test('returns an empty string for empty or nullish input', () => {
    assert.equal(sanitizeHtml(''), '');
    assert.equal(sanitizeHtml(null), '');
    assert.equal(sanitizeHtml(undefined), '');
  });

  test('coerces non-string input to a string', () => {
    assert.equal(sanitizeHtml(42), '42');
  });

  test('output never contains a script opening tag for common payloads', () => {
    const payloads = [
      '<img src=x onerror=alert(1)>',
      '<svg onload=alert(1)>',
      '<a href="javascript:alert(1)">click</a>',
      '<<script>script>alert(1)<</script>/script>',
      '<p>ok</p><script>alert(1)</script>',
    ];
    for (const payload of payloads) {
      const output = sanitizeHtml(payload);
      assert.equal(/<script/i.test(output), false, `payload leaked: ${payload}`);
      assert.equal(/javascript:/i.test(output), false, `payload leaked: ${payload}`);
      assert.equal(/\bon\w+=/i.test(output), false, `payload leaked: ${payload}`);
    }
  });
});
