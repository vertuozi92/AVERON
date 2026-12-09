import React, { useMemo } from 'react';
import { shallowEqual } from 'react-redux';
import { useTranslation } from 'react-i18next';

import type * as Types from '@/types';
import { Permission } from '@/types';

import { openErrorDialog, openUserInfo } from '@/services';
import { averon } from '@/services/averon';

import { ALLOWED_MESSAGE_KEYS } from '@/constants';

import { useContextMenu } from '@/providers/ContextMenu';

import { useAppSelector } from '@/hooks/useStore';
import { useMessageCtxMenu } from '@/hooks/context-menus/useMessageCtxMenu';

import MarkdownContent from '@/components/markdown-content';

import { getFormatTimestamp } from '@/utils/language';

interface ChannelMessageProps {
  messageGroup: Types.ChannelMessage & { contents: string[]; averonMessageIds: (string | null)[] };
}

const ChannelMessage: React.FC<ChannelMessageProps> = React.memo(({ messageGroup }) => {
  const { t } = useTranslation();
  const { showContextMenu } = useContextMenu();

  const user = useAppSelector(
    (state) => ({
      userId: state.user.data.userId,
      permissionLevel: state.user.data.permissionLevel,
    }),
    shallowEqual,
  );

  const currentServer = useAppSelector(
    (state) => ({
      serverId: state.currentServer.data.serverId,
      permissionLevel: state.currentServer.data.permissionLevel,
      lobbyId: state.currentServer.data.lobbyId,
    }),
    shallowEqual,
  );

  const currentChannel = useAppSelector(
    (state) => ({
      channelId: state.currentChannel.data.channelId,
      permissionLevel: state.currentChannel.data.permissionLevel,
      categoryId: state.currentChannel.data.categoryId,
    }),
    shallowEqual,
  );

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

  const { buildContextMenu: buildMessageContextMenu } = useMessageCtxMenu({
    user,
    currentServer,
    currentChannel,
    member: messageGroup,
  });

  const handleMessageContextMenu = (e: React.MouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    const { clientX: x, clientY: y } = e;
    showContextMenu(x, y, 'right-bottom', buildMessageContextMenu());
  };

  const handleUsernameClick = () => {
    openUserInfo(messageGroup.userId);
  };

  const handleMessageContentContextMenu = (e: React.MouseEvent<HTMLDivElement>, index: number) => {
    const messageId = messageGroup.averonMessageIds[index];
    if (!messageId || messageGroup.userId !== user.userId) return;

    e.preventDefault();
    e.stopPropagation();
    showContextMenu(e.clientX, e.clientY, 'right-bottom', [
      {
        id: 'edit-averon-message',
        label: 'Редактировать сообщение',
        icon: 'edit-nickname',
        onClick: () => {
          const content = window.prompt('Изменить сообщение:', messageGroup.contents[index]);
          if (content === null || !content.trim()) return;
          averon.editChannelMessage(currentServer.serverId, currentChannel.channelId, messageId, content).catch((error) => {
            openErrorDialog(error instanceof Error ? error : new Error('Не удалось изменить сообщение'), () => {});
          });
        },
      },
      {
        id: 'delete-averon-message',
        label: 'Удалить сообщение',
        onClick: () => {
          if (!window.confirm('Удалить это сообщение?')) return;
          averon.deleteChannelMessage(currentServer.serverId, currentChannel.channelId, messageId).catch((error) => {
            openErrorDialog(error instanceof Error ? error : new Error('Не удалось удалить сообщение'), () => {});
          });
        },
      },
    ]);
  };

  return (
    <div className="flex flex-col gap-[3px] items-start justify-start min-w-0 [&_.markdown-content_*]:wrap-anywhere">
      <div className="flex flex-row gap-[3px] items-center overflow-hidden" onContextMenu={handleMessageContextMenu}>
        {messageGroup.permissionLevel >= Permission.ChannelMod && <div className={`permission-${messageGroup.gender} permission-lv-${messageGroup.permissionLevel}`} />}
        {hasVip && <div className={`vip-icon vip-${messageGroup.vip}`} />}
        <div
          className={`overflow-hidden text-ellipsis whitespace-nowrap cursor-pointer select-text hover:underline ${hasVip ? 'text-text-vip-name hover:text-text-vip-name-hover' : 'text-text-username'}`}
          onClick={handleUsernameClick}
        >
          {messageGroup.nickname || messageGroup.name}
        </div>
        <div className="min-w-fit ml-[5px] text-text-color-quinary select-text">{formattedTimestamp}</div>
      </div>
      {formattedMessageContents.map((content, index) => (
        <div key={index} onContextMenu={(e) => handleMessageContentContextMenu(e, index)}>
          <MarkdownContent markdownText={content} />
        </div>
      ))}
    </div>
  );
});

ChannelMessage.displayName = 'ChannelMessage';

export default ChannelMessage;
