import { EMOJIS } from '@/constants';

const emojiRegex = /(?<![a-zA-Z0-9]):([^:]+):(?![a-zA-Z0-9])/g;
const discordTimestampRegex = /<time[^>]+data-timestamp=['"]([^'"]+)['"][^>]*><\/time>/g;
const userTagRegex = /<tag[^>]+data-tag=['"](.+?)(-(\d+))?(-(\w+))?['"][^>]*><\/tag>/g;
const ytRegex = /<yt[^>]+data-yt=['"]([^'"]+)['"][^>]*><\/yt>/g;
const twitchRegex = /<tw[^>]+data-tw=['"]([^'"]+)['"][^>]*><\/tw>/g;
const kickRegex = /<kick[^>]+data-kick=['"]([^'"]+)['"][^>]*><\/kick>/g;
const emojiBackRegex = /<img[^>]+data-emoji=['"]([^'"]+)['"][^>]*>/g;
const userTagBackRegex = /<span[^>]+data-name=['"]([^'"]+)['"][^>]*>(?:<span[^>]*?permission-([a-z]+)[^>]*?permission-lv-(\d+)[^>]*><\/span>)?[\s\S]*?<\/span><\/span>/g;
const ytBackRegex = /<iframe[^>]+data-yt=['"]([^'"]+)['"][^>]*><\/iframe>/g;
const twitchBackRegex = /<iframe[^>]+data-tw=['"]([^'"]+)['"][^>]*><\/iframe>/g;
const kickBackRegex = /<iframe[^>]+data-kick=['"]([^'"]+)['"][^>]*><\/iframe>/g;
const pTagRegex = /<p><\/p>/g;

export function escapeHtml(str: unknown): string {
  if (typeof str !== 'string') return str as string;

  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/(^|\n)&gt;\s/g, '$1> ');
}

export function fromTags(raw: string): string {
  return raw
    .replace(emojiRegex, (match, code) => {
      const emoji = EMOJIS.find((e) => e.code === code);
      if (!emoji) return match;
      return `<img data-emoji='${code}' loading='lazy' class='markdown-emoji' alt=':${code}:' src='${emoji.path}'/>`;
    })
    .replace(discordTimestampRegex, (_, timestamp) => {
      const date = new Date(parseInt(timestamp) * 1000);
      return date.toLocaleString();
    })
    .replace(userTagRegex, (_, rawName, _level, rawLevel = '2', _gender, rawGender = 'male') => {
      const name = String(rawName).slice(0, 64);
      const level = /^[0-9]{1,2}$/.test(rawLevel) ? rawLevel : '2';
      const gender = rawGender === 'female' ? 'female' : 'male';
      const safeName = escapeHtml(name);
      return `<span data-name='${safeName}'><span class='markdown-user-icon permission-${gender} permission-lv-${level}'></span><span class='markdown-user-name'>${safeName}</span></span>`;
    })
    .replace(ytRegex, (_, rawVideoId) => {
      const videoId = String(rawVideoId);
      if (!/^[A-Za-z0-9_-]{11}$/.test(videoId)) return escapeHtml(`<yt data-yt="${videoId}"></yt>`);
      return `<iframe data-yt='${videoId}' class='markdown-embed-video' allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" src="https://www.youtube.com/embed/${videoId}?autoplay=1" title="YouTube video" loading="lazy" referrerpolicy="strict-origin-when-cross-origin"></iframe>`;
    })
    .replace(twitchRegex, (_, rawChannel) => {
      const channel = String(rawChannel);
      if (!/^[A-Za-z0-9_]{1,25}$/.test(channel)) return escapeHtml(`<tw data-tw="${channel}"></tw>`);
      return `<iframe data-tw='${channel}' class='markdown-embed-video' allow="autoplay; fullscreen" src="https://player.twitch.tv/?channel=${channel}&autoplay=false&parent=localhost" title="Twitch stream" loading="lazy" referrerpolicy="strict-origin-when-cross-origin"></iframe>`;
    })
    .replace(kickRegex, (_, rawUsername) => {
      const username = String(rawUsername);
      if (!/^[A-Za-z0-9_-]{1,25}$/.test(username)) return escapeHtml(`<kick data-kick="${username}"></kick>`);
      return `<iframe data-kick='${username}' class='markdown-embed-video' allow="autoplay; fullscreen" src="https://player.kick.com/${username}" title="Kick stream" loading="lazy" referrerpolicy="strict-origin-when-cross-origin"></iframe>`;
    });
}

export function toTags(raw: string): string {
  return raw
    .replace(emojiBackRegex, (_: string, code: string) => {
      return `:${escapeHtml(code)}:`;
    })
    .replace(discordTimestampRegex, (_, timestamp) => {
      return `<time data-timestamp='${escapeHtml(timestamp)}'></time>`;
    })
    .replace(userTagBackRegex, (_: string, name: string, gender: string = 'male', level: string = '2') => {
      return `<tag data-tag='${escapeHtml(name)}-${escapeHtml(level)}-${escapeHtml(gender)}'></tag>`;
    })
    .replace(ytBackRegex, (_: string, videoId: string) => {
      return `<yt data-yt='${escapeHtml(videoId)}'></yt>`;
    })
    .replace(twitchBackRegex, (_: string, channel: string) => {
      return `<tw data-tw='${escapeHtml(channel)}'></tw>`;
    })
    .replace(kickBackRegex, (_: string, username: string) => {
      return `<kick data-kick='${escapeHtml(username)}'></kick>`;
    })
    .replace(pTagRegex, '');
}
