import { averon } from '@/services/averon';
import { getDefaultChannel, getDefaultFriend, getDefaultServer, getDefaultUser } from '@/utils/default';
import { Permission, RelationStatus } from '@/types';

import type * as Types from '@/types';

import {
  fetchFriendActivities as _fetchFriendActivities,
  fetchFriendGroup as _fetchFriendGroup,
  fetchFriendGroups as _fetchFriendGroups,
  fetchFriendApplication as _fetchFriendApplication,
  fetchFriendApplications as _fetchFriendApplications,
  fetchServerMembers as _fetchServerMembers,
  fetchServerOnlineMembers as _fetchServerOnlineMembers,
  fetchChannelMembers as _fetchChannelMembers,
  fetchMember as _fetchMember,
  fetchMemberApplication as _fetchMemberApplication,
  fetchMemberApplications as _fetchMemberApplications,
  fetchMemberInvitation as _fetchMemberInvitation,
  fetchMemberInvitations as _fetchMemberInvitations,
  fetchNotifications as _fetchNotifications,
  fetchAnnouncements as _fetchAnnouncements,
  fetchRecommendServers as _fetchRecommendServers,
  fetchDirectMessages as _fetchDirectMessages,
  uploadImage as _uploadImage,
} from '@/services';

type AveronProfile = Awaited<ReturnType<typeof averon.currentUser>>;
type AveronServer = Awaited<ReturnType<typeof averon.servers>>[number];
type AveronChannel = Awaited<ReturnType<typeof averon.channels>>[number];

function permissionForRole(role: string): Permission {
  switch (role) {
    case 'owner': return Permission.ServerOwner;
    case 'admin': return Permission.ServerAdmin;
    case 'moderator': return Permission.ChannelAdmin;
    default: return Permission.Member;
  }
}

function mapAveronServer(userId: string, server: AveronServer): Types.Server {
  const permissionLevel = permissionForRole(server.role);
  const parsedCreatedAt = Date.parse(server.createdAt);
  const createdAt = Number.isFinite(parsedCreatedAt) ? parsedCreatedAt : 0;
  return getDefaultServer({
    userId,
    serverId: server.id,
    ownerId: server.ownerId,
    name: server.name,
    description: server.description,
    visibility: server.visibility === 'private' ? 'private' : 'public',
    isOwned: server.role === 'owner',
    permissionLevel,
    createdAt,
    updatedAt: createdAt,
  });
}

function mapAveronChannel(channel: AveronChannel): Types.Channel {
  const parsedCreatedAt = Date.parse(channel.createdAt);
  const createdAt = Number.isFinite(parsedCreatedAt) ? parsedCreatedAt : 0;
  return {
    ...getDefaultChannel({
      channelId: channel.id,
      serverId: channel.serverId,
      name: channel.name,
      announcement: channel.description,
      order: channel.position,
      type: 'channel',
      createdAt,
      updatedAt: createdAt,
    }),
  };
}

function mapAveronUser(user: AveronProfile): Types.User {
  const lastActiveAt = user.lastSeenAt ? Date.parse(user.lastSeenAt) : 0;
  return getDefaultUser({
    userId: user.id,
    name: user.username,
    displayId: user.id,
    avatar: user.avatarUrl || '',
    avatarUrl: user.avatarUrl || '/default/userAvatar.svg',
    about: user.bio || '',
    status: user.status,
    lastActiveAt: Number.isFinite(lastActiveAt) ? lastActiveAt : 0,
  });
}

type AveronFriend = Awaited<ReturnType<typeof averon.friends>>[number];

function mapAveronFriend(userId: string, friend: AveronFriend): Types.Friend {
  const lastActiveAt = friend.lastSeenAt ? Date.parse(friend.lastSeenAt) : 0;
  return getDefaultFriend({
    userId,
    targetId: friend.id,
    name: friend.username,
    displayId: friend.id,
    avatar: friend.avatarUrl || '',
    avatarUrl: friend.avatarUrl || '/default/userAvatar.svg',
    about: friend.bio || '',
    status: friend.status,
    lastActiveAt: Number.isFinite(lastActiveAt) ? lastActiveAt : 0,
    relationStatus: RelationStatus.Friend,
  });
}

export async function fetchUser(params: { userId: string }): Promise<Types.User | null> {
  try {
    const user = await averon.userProfile(params.userId);
    return mapAveronUser(user);
  } catch (error) {
    if (error instanceof Error && (error as Error & { status?: number }).status === 404) return null;
    throw error;
  }
}

export async function fetchUserHotReload(params: { userId: string }): Promise<Types.User | null> {
  try {
    const user = await averon.currentUser();
    if (user.id !== params.userId) return null;
    return mapAveronUser(user);
  } catch (error) {
    if (error instanceof Error && [401, 403].includes((error as Error & { status?: number }).status || 0)) return null;
    throw error;
  }
}

export async function fetchFriend(params: { userId: string; targetId: string }): Promise<Types.Friend | null> {
  const friends = await averon.friends();
  const friend = friends.find((item) => item.id === params.targetId);
  return friend ? mapAveronFriend(params.userId, friend) : null;
}

export async function fetchFriends(params: { userId: string }): Promise<Types.Friend[]> {
  const friends = await averon.friends();
  return friends.map((friend) => mapAveronFriend(params.userId, friend));
}

export async function fetchFriendActivities(params: { userId: string }): Promise<Types.FriendActivity[]> {
  return await _fetchFriendActivities(params);
}

export async function fetchFriendGroup(params: { userId: string; friendGroupId: string }): Promise<Types.FriendGroup | null> {
  return await _fetchFriendGroup(params);
}

export async function fetchFriendGroups(params: { userId: string }): Promise<Types.FriendGroup[]> {
  return await _fetchFriendGroups(params);
}

export async function fetchFriendApplication(params: { receiverId: string; senderId: string }): Promise<Types.FriendApplication | null> {
  return await _fetchFriendApplication(params);
}

export async function fetchFriendApplications(params: { receiverId: string }): Promise<Types.FriendApplication[]> {
  return await _fetchFriendApplications(params);
}

export async function fetchServer(params: { userId: string; serverId: string }): Promise<Types.Server | null> {
  const servers = await averon.servers();
  const server = servers.find((item) => item.id === params.serverId);
  return server ? mapAveronServer(params.userId, server) : null;
}

export async function fetchServers(params: { userId: string }): Promise<Types.Server[]> {
  const servers = await averon.servers();
  return servers.map((server) => mapAveronServer(params.userId, server));
}

export async function fetchServerMembers(params: { serverId: string }): Promise<Types.Member[]> {
  return await _fetchServerMembers(params);
}

export async function fetchServerOnlineMembers(params: { serverId: string }): Promise<Types.OnlineMember[]> {
  return await _fetchServerOnlineMembers(params);
}

export async function fetchChannel(params: { userId: string; serverId: string; channelId: string }): Promise<Types.Channel | null> {
  const channels = await averon.channels(params.serverId);
  const channel = channels.find((item) => item.id === params.channelId);
  return channel ? mapAveronChannel(channel) : null;
}

export async function fetchChannels(params: { userId: string; serverId: string }): Promise<Types.Channel[]> {
  const channels = await averon.channels(params.serverId);
  return channels.filter((channel) => channel.kind !== 'category').map(mapAveronChannel);
}

export async function fetchChannelMembers(params: { serverId: string; channelId: string }): Promise<Types.Member[]> {
  return await _fetchChannelMembers(params);
}

export async function fetchMember(params: { userId: string; serverId: string; channelId?: string }): Promise<Types.Member | null> {
  return await _fetchMember(params);
}

export async function fetchMemberApplication(params: { userId: string; serverId: string }): Promise<Types.MemberApplication | null> {
  return await _fetchMemberApplication(params);
}

export async function fetchMemberApplications(params: { serverId: string }): Promise<Types.MemberApplication[]> {
  return await _fetchMemberApplications(params);
}

export async function fetchMemberInvitation(params: { receiverId: string; serverId: string }): Promise<Types.MemberInvitation | null> {
  return await _fetchMemberInvitation(params);
}

export async function fetchMemberInvitations(params: { receiverId: string }): Promise<Types.MemberInvitation[]> {
  return await _fetchMemberInvitations(params);
}

export async function fetchNotifications(params: { region: string }): Promise<Types.Notification[]> {
  return await _fetchNotifications(params);
}

export async function fetchAnnouncements(params: { region: string }): Promise<Types.Announcement[]> {
  return await _fetchAnnouncements(params);
}

export async function fetchRecommendServers(params: { region: string }): Promise<Types.RecommendServer[]> {
  return await _fetchRecommendServers(params);
}

export async function fetchDirectMessages(params: { targetId: string; page: number; sinceMs?: number; keyword?: string }): Promise<Types.HistoryPage | null> {
  return await _fetchDirectMessages(params);
}

export async function fetchChannelMessages(params: {
  serverId: string;
  channelId: string;
  page: number;
  sinceMs?: number;
  keyword?: string;
}): Promise<Types.HistoryPage | null> {
  const history = await averon.channelHistory(params.serverId, params.channelId, {
    limit: 50,
    page: params.page,
    since: params.sinceMs ? new Date(params.sinceMs).toISOString() : undefined,
    q: params.keyword,
  });
  const messages: Types.HistoryPage['messages'] = history.messages.map((message) => {
    const createdAt = Date.parse(message.createdAt);
    return {
      messageId: message.id,
      content: message.content,
      createdAt: Number.isFinite(createdAt) ? createdAt : 0,
      attachment: message.attachment ?? null,
      sender: {
        userId: message.senderId,
        name: message.senderUsername || message.senderId,
        nickname: null,
        avatarUrl: message.senderAvatarUrl || null,
      },
    };
  });

  return {
    messages,
    total: history.total ?? messages.length,
    page: history.page ?? params.page,
    pageSize: history.pageSize ?? 50,
  };
}

export async function uploadImage(params: {
  folder: string;
  imageName: string;
  imageUnit8Array: Uint8Array;
  targetServerId?: string;
  targetChannelId?: string;
}): Promise<{ imageName: string; imageUrl: string } | null> {
  return await _uploadImage(params);
}

export async function searchServer(params: { query: string }): Promise<Types.Server[]> {
  const [user, servers] = await Promise.all([averon.currentUser(), averon.discoverServers(params.query)]);
  return servers.map((server) => mapAveronServer(user.id, { ...server, role: 'member', visibility: 'public' }));
}

export async function searchUser(params: { query: string }): Promise<Types.User[]> {
  const users = await averon.searchUsers(params.query);
  return users.map(mapAveronUser);
}
