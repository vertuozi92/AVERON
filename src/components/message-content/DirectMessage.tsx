import React, { useMemo } from 'react';
import { useTranslation } from 'react-i18next';

import type * as Types from '@/types';

import { openUserInfo, openErrorDialog } from '@/services';
import { averon } from '@/services/averon';

import { ALLOWED_MESSAGE_KEYS } from '@/constants';

import MarkdownContent from '@/components/markdown-content';

import { getFormatTimestamp } from '@/utils/language';

interface DirectMessageProps {
  messageGroup: Types.DirectMessage & { contents: string[]; attachments: (Types.MessageAttachment | null)[] };
}

const DirectMessage: React.FC<DirectMessageProps> = React.memo(({ messageGroup }) => {
  const { t } = useTranslation();
  const hasVip = messageGroup.vip > 0;
  const formattedTimestamp = getFormatTimestamp(messageGroup.timestamp);

  const formattedMessageContents = useMemo(
    () =>
      messageGroup.contents.map((content) =>
        content
          .split(' ')
          .map((c) => (ALLOWED_MESSAGE_KEYS.includes(c) ? t(c) : c))
          .join(' '),
      ),
    [messageGroup.contents, t],
  );

  const handleUsernameClick = () => {
    openUserInfo(messageGroup.userId);
  };

  const handleAttachmentDownload = async (attachment: Types.MessageAttachment) => {
    try {
      const blob = await averon.downloadAttachment(attachment.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = attachment.originalName;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (error) {
      openErrorDialog(error instanceof Error ? error : new Error('Не удалось скачать вложение'), () => {});
    }
  };

  return (
    <div className="flex flex-col gap-[3px] items-start justify-start min-w-0 [&_.markdown-content_*]:wrap-anywhere">
      <div className="flex flex-row gap-[3px] items-center overflow-hidden">
        <div
          className={`overflow-hidden text-ellipsis whitespace-nowrap cursor-pointer select-text hover:underline ${hasVip ? 'text-text-vip-name hover:text-text-vip-name-hover' : 'text-text-username'}`}
          onClick={handleUsernameClick}
        >
          {messageGroup.name}
        </div>
        <div className="min-w-fit ml-[5px] text-text-color-quinary select-text">{formattedTimestamp}</div>
      </div>
      {formattedMessageContents.map((content, index) => (
        <div key={index}>
          <MarkdownContent markdownText={content} />
          {messageGroup.attachments[index] && (
            <button type="button" className="mt-[4px] flex items-center gap-[6px] text-text-link hover:underline" onClick={() => handleAttachmentDownload(messageGroup.attachments[index]!)}>
              <span aria-hidden="true">📎</span>
              <span>{messageGroup.attachments[index]!.originalName}</span>
              <span className="text-text-color-senary">({Math.max(1, Math.ceil(messageGroup.attachments[index]!.sizeBytes / 1024))} КБ)</span>
            </button>
          )}
        </div>
      ))}
    </div>
  );
});

DirectMessage.displayName = 'DirectMessage';

export default DirectMessage;
