import { createSlice, PayloadAction } from '@reduxjs/toolkit';

import type * as Types from '@/types';

interface ChannelMessagesState {
  data: (Types.ChannelMessage | Types.PromptMessage)[];
}

const initialState: ChannelMessagesState = {
  data: [],
};

export const channelMessagesSlice = createSlice({
  name: 'channelMessages',
  initialState,
  reducers: {
    setChannelMessages: (state, action: PayloadAction<(Types.ChannelMessage | Types.PromptMessage)[]>) => {
      state.data = action.payload;
    },
    addChannelMessages: (state, action: PayloadAction<(Types.ChannelMessage | Types.PromptMessage)[]>) => {
      const knownIds = new Set(
        state.data.flatMap((message) => ('averonMessageId' in message && message.averonMessageId ? [message.averonMessageId] : [])),
      );
      const incoming = action.payload.filter((message) => {
        if (!('averonMessageId' in message) || !message.averonMessageId) return true;
        if (knownIds.has(message.averonMessageId)) return false;
        knownIds.add(message.averonMessageId);
        return true;
      });
      state.data = state.data.concat(incoming);
    },
    mergeAveronChannelMessages: (state, action: PayloadAction<Types.ChannelMessage[]>) => {
      const existing = state.data.filter((item): item is Types.ChannelMessage => 'averonMessageId' in item && !!item.averonMessageId);
      const merged = new Map<string, Types.ChannelMessage>();
      existing.forEach((message) => merged.set(message.averonMessageId!, message));
      action.payload.forEach((message) => merged.set(message.averonMessageId!, message));
      const legacy = state.data.filter((item) => !('averonMessageId' in item && item.averonMessageId));
      state.data = legacy.concat(Array.from(merged.values()).sort((a, b) => a.timestamp - b.timestamp));
    },
    updateAveronChannelMessage: (state, action: PayloadAction<{ messageId: string; content: string }>) => {
      const message = state.data.find((item): item is Types.ChannelMessage => 'averonMessageId' in item && item.averonMessageId === action.payload.messageId);
      if (message) message.content = action.payload.content;
    },
    removeAveronChannelMessage: (state, action: PayloadAction<{ messageId: string }>) => {
      state.data = state.data.filter((item) => !('averonMessageId' in item && item.averonMessageId === action.payload.messageId));
    },
    clearChannelMessages: (state) => {
      state.data = [];
    },
  },
});

export const { setChannelMessages, addChannelMessages, mergeAveronChannelMessages, updateAveronChannelMessage, removeAveronChannelMessage, clearChannelMessages } = channelMessagesSlice.actions;

export default channelMessagesSlice.reducer;
