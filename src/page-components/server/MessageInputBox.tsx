import React, { useCallback, useEffect, useRef, useState } from 'react';
import { shallowEqual } from 'react-redux';
import { useTranslation } from 'react-i18next';
import { useEditor, EditorContent } from '@tiptap/react';
import type { Editor } from '@tiptap/react';
import StarterKit from '@tiptap/starter-kit';
import Placeholder from '@tiptap/extension-placeholder';
import Color from '@tiptap/extension-color';
import TextAlign from '@tiptap/extension-text-align';
import { TextStyle, FontSize, FontFamily } from '@tiptap/extension-text-style';

import { Permission } from '@/types';
import type * as Types from '@/types';

import { averon } from '@/services/averon';

import { openAlertDialog } from '@/services';

import { useContextMenu } from '@/providers/ContextMenu';

import { useAppSelector } from '@/hooks/useStore';

import { EmojiNode } from '@/extensions/emoji-node';
import { YouTubeNode, TwitchNode, KickNode } from '@/extensions/embed-node';
import { ImageNode } from '@/extensions/image-node';
import { ChatEnter } from '@/extensions/chat-enter';

import { toTags } from '@/utils/tag-converter';

const MEMBER_TEXT_MAX_LENGTH = 3000;

// Main Service counts the sent HTML without its tags and emoji codes, so line breaks, emoji and embeds add nothing.
function getTextLength(editor: Editor): number {
  return editor.getText({ blockSeparator: '', textSerializers: { hardBreak: () => '' } }).length;
}

const MessageInputBox: React.FC = React.memo(() => {
  const { t } = useTranslation();
  const { showEmojiPicker } = useContextMenu();

  const editor = useEditor({
    extensions: [
      StarterKit,
      Placeholder.configure({ placeholder: ({ editor }) => (editor.storage as unknown as { placeholder: string }).placeholder }),
      Color,
      TextAlign.configure({ types: ['paragraph', 'heading'] }),
      TextStyle,
      FontFamily,
      FontSize,
      EmojiNode,
      YouTubeNode,
      TwitchNode,
      KickNode,
      ImageNode,
      ChatEnter,
    ],
    content: '',
    onUpdate: ({ editor }) => {
      messageInputRef.current = toTags(editor.getHTML());
      setTextLength(getTextLength(editor));
    },
    immediatelyRender: true,
  });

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
    }),
    shallowEqual,
  );

  const currentChannel = useAppSelector(
    (state) => ({
      channelId: state.currentChannel.data.channelId,
      permissionLevel: state.currentChannel.data.permissionLevel,
      guestTextMaxLength: state.currentChannel.data.guestTextMaxLength,
      guestTextGapSeconds: state.currentChannel.data.guestTextGapSeconds,
      guestTextWaitSeconds: state.currentChannel.data.guestTextWaitSeconds,
      isTextMuted: state.currentChannel.data.isTextMuted,
      forbidText: state.currentChannel.data.forbidText,
      forbidGuestText: state.currentChannel.data.forbidGuestText,
    }),
    shallowEqual,
  );

  const messageInputRef = useRef<string>('');
  const isUploadingRef = useRef<boolean>(false);
  const pendingAttachmentRef = useRef<Types.MessageAttachment | null>(null);
  const isSendingRef = useRef<boolean>(false);
  const isComposingRef = useRef<boolean>(false);
  const fontSizeRef = useRef<string>('13px');
  const textColorRef = useRef<string>('#000000');
  const [lastJoinChannelTime, setLastJoinChannelTime] = useState<number>(0);
  const [lastMessageTime, setLastMessageTime] = useState<number>(0);
  const [textLength, setTextLength] = useState<number>(0);
  const permissionLevel = Math.max(user.permissionLevel, currentServer.permissionLevel, currentChannel.permissionLevel);
  const maxLength = permissionLevel < Permission.Member ? currentChannel.guestTextMaxLength : MEMBER_TEXT_MAX_LENGTH;
  const isCloseToMaxLength = textLength >= maxLength - 100;
  const isWarning = textLength > maxLength;
  const isForbidByMutedText = currentChannel.isTextMuted;
  const isForbidByForbidText = permissionLevel < Permission.ChannelMod && currentChannel.forbidText;
  const isForbidByForbidGuestText = permissionLevel < Permission.Member && currentChannel.forbidGuestText;
  const disabled = isForbidByMutedText || isForbidByForbidText || isForbidByForbidGuestText;

  const setStyles = useCallback(() => {
    editor?.chain().setColor(textColorRef.current).setFontSize(fontSizeRef.current).focus().run();
  }, [editor]);

  const handleEmojiSelect = (code: string) => {
    editor?.chain().insertEmoji({ code }).setColor(textColorRef.current).setFontSize(fontSizeRef.current).focus().run();
    setStyles();
  };

  const handleFontSizeChange = (size: string) => {
    fontSizeRef.current = size;
    editor?.chain().setFontSize(size).focus().run();
  };

  const handleTextColorChange = (color: string) => {
    textColorRef.current = color;
    editor?.chain().setColor(color).focus().run();
  };

  const handleEmojiPickerClick = (e: React.MouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    const { left: x, top: y } = e.currentTarget.getBoundingClientRect();
    showEmojiPicker(x, y, 'right-top', e.currentTarget as HTMLElement, true, fontSizeRef.current, textColorRef.current, handleEmojiSelect, handleFontSizeChange, handleTextColorChange);
  };

  const uploadMessageAttachment = async (file: File) => {
    if (isUploadingRef.current || pendingAttachmentRef.current) {
      openAlertDialog('Сначала отправь уже добавленное вложение.', () => {});
      return;
    }
    if (file.size < 1 || file.size > 10 * 1024 * 1024) {
      openAlertDialog('Размер вложения должен быть не больше 10 МБ.', () => {});
      return;
    }
    isUploadingRef.current = true;
    try {
      const attachment = await averon.uploadChannelAttachment(currentServer.serverId, currentChannel.channelId, file);
      pendingAttachmentRef.current = attachment;
      editor?.chain().insertContent(`📎 ${attachment.originalName}`).focus().run();
    } catch (error) {
      openAlertDialog(error instanceof Error ? error.message : 'Не удалось загрузить вложение.', () => {});
    } finally {
      isUploadingRef.current = false;
    }
  };

  const handleInputPaste = (e: React.ClipboardEvent<HTMLDivElement>) => {
    const imageItem = Array.from(e.clipboardData.items).find((item) => item.type.startsWith('image/'));
    const image = imageItem?.getAsFile();
    if (!image) return;
    e.preventDefault();
    void uploadMessageAttachment(image);
  };

  const handleInputDrop = (e: React.DragEvent<HTMLDivElement>) => {
    const file = e.dataTransfer.files[0];
    if (!file) return;
    e.preventDefault();
    void uploadMessageAttachment(file);
  };

  const handleInputKeyDown = async (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (disabled) return;
    if (isWarning) return;
    if (isComposingRef.current) return;
    if (e.shiftKey || e.ctrlKey) return;

    if (e.key === 'Enter') {
      e.preventDefault();
      if (isSendingRef.current || (messageInputRef.current.trim().length === 0 && !pendingAttachmentRef.current)) return;

      // Nothing re-renders this component as time passes, so the guest wait and gap times are measured when the message is sent.
      const now = Date.now();

      const isForbidByForbidGuestTextWait = permissionLevel < Permission.Member && now - lastJoinChannelTime < currentChannel.guestTextWaitSeconds * 1000;
      const isForbidByForbidGuestTextGap = permissionLevel < Permission.Member && now - lastMessageTime < currentChannel.guestTextGapSeconds * 1000;
      const isForbidByGuestTextTime = isForbidByForbidGuestTextWait || isForbidByForbidGuestTextGap;
      if (isForbidByGuestTextTime) return;

      const content = messageInputRef.current;
      isSendingRef.current = true;
      editor?.setEditable(false);

      try {
        await averon.sendChannelMessage(currentServer.serverId, currentChannel.channelId, content, pendingAttachmentRef.current?.id);
        setLastMessageTime(Date.now());
        messageInputRef.current = '';
        pendingAttachmentRef.current = null;
        editor?.chain().setContent('').setColor(textColorRef.current).setFontSize(fontSizeRef.current).focus().run();
        setStyles();
      } catch (error) {
        const retryAfterSeconds = (error as Error & { retryAfterSeconds?: number }).retryAfterSeconds;
        const message = retryAfterSeconds
          ? `Слишком часто отправляешь сообщения. Повтори через ${retryAfterSeconds} сек.`
          : error instanceof Error
            ? error.message
            : 'Не удалось отправить сообщение через AVERON.';
        openAlertDialog(message, () => {});
      } finally {
        isSendingRef.current = false;
        editor?.setEditable(true);
        editor?.commands.focus();
      }
    }
  };

  const handleInputCompositionStart = () => {
    isComposingRef.current = true;
  };

  const handleInputCompositionEnd = () => {
    isComposingRef.current = false;
  };

  useEffect(() => {
    editor?.on('selectionUpdate', setStyles);
  }, [editor, setStyles]);

  useEffect(() => {
    if (currentChannel.channelId) {
      if (pendingAttachmentRef.current) {
        pendingAttachmentRef.current = null;
        messageInputRef.current = '';
        editor?.commands.clearContent();
        setTextLength(0);
      }
      setLastJoinChannelTime(Date.now());
      setLastMessageTime(0);
    }
  }, [currentChannel.channelId, editor]);

  return (
    <div
      className={`flex flex-1 flex-row gap-[5px] justify-start max-w-full p-[5px] bg-background border rounded-[5px] shadow-[inset_1px_1px_3px_rgb(0_0_0/10%)] ${isWarning ? 'border-text-warning' : 'border-border'}`}
    >
      <div
        className="w-[18px] h-[18px] bg-no-repeat bg-center bg-contain before:block before:min-w-[18px] before:min-h-[18px] before:cursor-pointer before:content-[''] before:bg-[url('/channel/FaceButton.svg')] before:bg-no-repeat before:bg-[position:0_0] hover:before:bg-[position:-18px_0] active:before:bg-[position:-36px_0]"
        onMouseDown={handleEmojiPickerClick}
      />
      <EditorContent
        editor={editor}
        className="flex-1 overflow-auto resize-none [&_div]:h-full markdown-content"
        style={{ wordBreak: 'break-all', border: 'none' }}
        onPaste={handleInputPaste}
        onDrop={handleInputDrop}
        onDragOver={(e) => e.preventDefault()}
        onKeyDown={handleInputKeyDown}
        onCompositionStart={handleInputCompositionStart}
        onCompositionEnd={handleInputCompositionEnd}
        maxLength={maxLength}
      />
      {isCloseToMaxLength && (
        <div className="absolute right-[5px] bottom-[5px] text-[0.9rem] text-text-color-senary">
          {textLength}/{maxLength}
        </div>
      )}
    </div>
  );
});

MessageInputBox.displayName = 'MessageInputBox';

export default MessageInputBox;
