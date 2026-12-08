import assert from 'node:assert/strict';
import { test } from 'node:test';

const { escapeHtml, fromTags, toTags } = await import('@/utils/tag-converter');

test('escapeHtml escapes markup but keeps quote markers at line starts', () => {
  assert.equal(escapeHtml('<b>&</b>'), '&lt;b&gt;&amp;&lt;/b&gt;');
  assert.equal(escapeHtml("\"'"), '&quot;&#39;');
  assert.equal(escapeHtml('> quoted\n> again'), '> quoted\n> again');
});

test('unknown emoji codes are left as typed', () => {
  assert.equal(fromTags('see :not-an-emoji: here'), 'see :not-an-emoji: here');
});

test('a user tag survives the editor round trip with its level and gender', () => {
  const tag = "<tag data-tag='Alice-5-female'></tag>";
  const html = fromTags(tag);
  assert.match(html, /permission-female permission-lv-5/);
  assert.equal(toTags(html), tag);
});

test('a user tag without level or gender falls back to the defaults', () => {
  assert.equal(toTags(fromTags("<tag data-tag='Bob'></tag>")), "<tag data-tag='Bob-2-male'></tag>");
});

test('embedded videos convert to tags and back', () => {
  for (const tag of ["<yt data-yt='dQw4w9WgXcQ'></yt>", "<tw data-tw='somechannel'></tw>", "<kick data-kick='someone'></kick>"]) {
    assert.equal(toTags(fromTags(tag)), tag);
  }
});

test('empty paragraphs from the editor are dropped', () => {
  assert.equal(toTags('<p>hi</p><p></p>'), '<p>hi</p>');
});

test('unsafe embed identifiers are not converted into iframes', () => {
  const html = fromTags("<yt data-yt='x\" onload=alert(1)'></yt><tw data-tw='bad/channel'></tw><kick data-kick='bad name'></kick>");
  assert.doesNotMatch(html, /<iframe/i);
  assert.match(html, /&lt;yt/);
});

test('user tags escape quotes and markup before creating HTML', () => {
  const html = fromTags("<tag data-tag='x&quot; onmouseover=alert(1)-2-male'></tag>");
  assert.doesNotMatch(html, /data-name='[^']*\"/i);
  assert.match(html, /&amp;quot;/);
});