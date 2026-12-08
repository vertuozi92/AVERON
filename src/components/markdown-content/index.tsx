/* eslint-disable @next/next/no-img-element */
import React, { useMemo } from 'react';
import ReactMarkdown from 'react-markdown';
import { Components } from 'react-markdown';
import rehypeHighlight from 'rehype-highlight';
import rehypeRaw from 'rehype-raw';
import DOMPurify from 'dompurify';

import { useImageViewer } from '@/providers/ImageViewer';

import ActionLink from '@/components/action-link';
import { SafeExternalLink } from '@/components/averon/safe-external-link';

import { fromTags } from '@/utils/tag-converter';

import { INVITE_LINK_REGEX } from '@/constants';

import 'highlight.js/styles/github.css';

const ALLOWED_TAGS = [
  'span',
  'img',
  'p',
  'br',
  'h1',
  'h2',
  'h3',
  'ul',
  'ol',
  'li',
  'blockquote',
  'a',
  'u',
  'table',
  'thead',
  'tbody',
  'tr',
  'th',
  'td',
  'hr',
  'strong',
  'em',
  'code',
  'pre',
  'yt',
  'tw',
  'kick',
  'tag',
  'time',
];

const ALLOWED_ATTR: string[] = [
  'id',
  'src',
  'alt',
  'class',
  'href',
  'controls',
  'width',
  'height',
  'allowfullscreen',
  'loading',
  'title',
  'referrerpolicy',
  'type',
  'style',
  'data-yt',
  'data-tw',
  'data-kick',
  'data-tag',
  'data-timestamp',
  'customlink',
];

interface MarkdownContentProps {
  markdownText: string;
  isSelectable?: boolean;
  imageSize?: 'small' | 'medium' | 'big';
}

const MarkdownContent: React.FC<MarkdownContentProps> = React.memo(({ markdownText, isSelectable = true, imageSize = 'small' }) => {
  const { selectImage } = useImageViewer();

  const components: Components = {
    div: ({ ...props }: React.HTMLAttributes<HTMLDivElement>) => <div {...props} />,
    span: ({ ...props }: React.HTMLAttributes<HTMLSpanElement>) => <span {...props} />,
    h1: ({ ...props }: React.HTMLAttributes<HTMLHeadingElement>) => <h1 {...props} />,
    h2: ({ ...props }: React.HTMLAttributes<HTMLHeadingElement>) => <h2 {...props} />,
    h3: ({ ...props }: React.HTMLAttributes<HTMLHeadingElement>) => <h3 {...props} />,
    p: ({ ...props }: React.HTMLAttributes<HTMLParagraphElement>) => <p {...props} />,
    ul: ({ ...props }: React.HTMLAttributes<HTMLUListElement>) => <ul {...props} />,
    ol: ({ ...props }: React.HTMLAttributes<HTMLOListElement>) => <ol {...props} />,
    li: ({ ...props }: React.HTMLAttributes<HTMLLIElement>) => <li {...props} />,
    blockquote: ({ ...props }: React.BlockquoteHTMLAttributes<HTMLQuoteElement>) => <blockquote {...props} />,
    a: ({ href, children, ...props }: React.AnchorHTMLAttributes<HTMLAnchorElement>) => {
      if (!href) return <a {...props} rel="noopener noreferrer" />;
      const isInvitelink = INVITE_LINK_REGEX.test(href);
      if (isInvitelink) return <ActionLink href={href} />;
      if (/^https?:\/\//i.test(href)) {
        return (
          <SafeExternalLink href={href} className={props.className} title={props.title}>
            {children}
          </SafeExternalLink>
        );
      }
      return (
        <a {...props} href={href} rel="noopener noreferrer nofollow">
          {children}
        </a>
      );
    },
    table: ({ ...props }: React.TableHTMLAttributes<HTMLTableElement>) => <table className="markdown-table-wrapper" {...props} />,
    th: ({ ...props }: React.ThHTMLAttributes<HTMLTableHeaderCellElement>) => <th {...props} />,
    td: ({ ...props }: React.TdHTMLAttributes<HTMLTableCellElement>) => <td {...props} />,
    hr: ({ ...props }: React.HTMLAttributes<HTMLHRElement>) => <hr {...props} />,
    img: ({ alt, src, ...props }: React.ImgHTMLAttributes<HTMLImageElement>) => (
      <img
        loading="lazy"
        alt={alt}
        src={src}
        {...props}
        onClick={() => {
          if (typeof src !== 'string') return;
          selectImage(src);
        }}
      />
    ),
    code: ({ children, ...props }: React.HTMLAttributes<HTMLElement>) => <code {...props}>{children}</code>,
    pre: ({ ...props }: React.HTMLAttributes<HTMLPreElement>) => <pre {...props} />,
  };

  const parsed = markdownText.replace(/<@([^>]+)-([^>]+)-([^>]+)>/g, '<tag data-tag="$1-$2-$3"></tag>').replace(/<t:(\d+):(.*?)>/g, '<time data-timestamp="$1"></time>');
  // First pass removes user-supplied raw HTML, including iframe/script markup.
  const sanitized = useMemo(() => DOMPurify.sanitize(parsed, { ALLOWED_TAGS, ALLOWED_ATTR }), [parsed]);
  // Custom tags are converted to embed markup after the first pass, so sanitize
  // again. Only the known embed iframe tag is allowed in this second pass.
  const converted = useMemo(() => {
    const expanded = fromTags(sanitized);
    return DOMPurify.sanitize(expanded, {
      ALLOWED_TAGS: [...ALLOWED_TAGS, 'iframe'],
      ALLOWED_ATTR: [...ALLOWED_ATTR, 'allow', 'data-emoji', 'data-name'],
      FORBID_TAGS: ['script', 'style', 'svg', 'math', 'object', 'embed', 'form', 'input', 'textarea', 'button', 'meta', 'link'],
      FORBID_ATTR: ['srcdoc', 'formaction'],
    });
  }, [sanitized]);

  return (
    <div className={`markdown-content image-size-${imageSize}`} style={{ userSelect: isSelectable ? 'text' : 'none' }}>
      <ReactMarkdown remarkPlugins={[]} rehypePlugins={[rehypeRaw, rehypeHighlight]} components={components} skipHtml={false} unwrapDisallowed={false}>
        {converted}
      </ReactMarkdown>
    </div>
  );
});

MarkdownContent.displayName = 'MarkdownContent';

export default MarkdownContent;
