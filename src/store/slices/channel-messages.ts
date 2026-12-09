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
      state.data = state.data.concat(action.payload);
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

export const { setChannelMessages, addChannelMessages, updateAveronChannelMessage, removeAveronChannelMessage, clearChannelMessages } = channelMessagesSlice.actions;

export default channelMessagesSlice.reducer;
