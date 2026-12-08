'use client';

import React, { useEffect, useState } from 'react';
import { averonSession } from '@/services/averon-session';
import { averon } from '@/services/averon';

type SecurityEvent = { id: string; eventType: string; ipAddress: string | null; userAgent: string | null; createdAt: string };

type Session = {
  id: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
  current: boolean;
};

function deviceName(userAgent: string | null) {
  if (!userAgent) return 'Неизвестное устройство';
  const browser = /Edg\//.test(userAgent)
    ? 'Microsoft Edge'
    : /OPR\//.test(userAgent)
      ? 'Opera'
      : /Firefox\//.test(userAgent)
        ? 'Firefox'
        : /Chrome\//.test(userAgent)
          ? 'Chrome'
          : /Safari\//.test(userAgent)
            ? 'Safari'
            : 'Браузер';
  const os = /Windows/.test(userAgent)
    ? 'Windows'
    : /Android/.test(userAgent)
      ? 'Android'
      : /iPhone|iPad/.test(userAgent)
        ? 'iOS'
        : /Mac OS/.test(userAgent)
          ? 'macOS'
          : /Linux/.test(userAgent)
            ? 'Linux'
            : 'устройство';
  return browser + ' · ' + os;
}

function date(value: string | null) {
  return value ? new Date(value).toLocaleString('ru-RU') : 'Нет данных';
}

export default function SecurityPage(): React.JSX.Element {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [twoFactorEnabled, setTwoFactorEnabled] = useState(false);
  const [totpSecret, setTotpSecret] = useState('');
  const [totpUri, setTotpUri] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [remainingRecoveryCodes, setRemainingRecoveryCodes] = useState(0);
  const [recoveryPassword, setRecoveryPassword] = useState('');
  const [recoveryTotpCode, setRecoveryTotpCode] = useState('');
  const [disablePassword, setDisablePassword] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordCode, setPasswordCode] = useState('');
  const [email, setEmail] = useState<{ email: string; verified: boolean } | null>(null);
  const [newEmail, setNewEmail] = useState('');
  const [emailPassword, setEmailPassword] = useState('');
  const [emailCode, setEmailCode] = useState('');
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [revokeAllPassword, setRevokeAllPassword] = useState('');
  const [revokeAllCode, setRevokeAllCode] = useState('');
  const [holdPassword, setHoldPassword] = useState('');
  const [holdCode, setHoldCode] = useState('');
  const [trustedDevices, setTrustedDevices] = useState<
    Array<{ id: string; label: string; trustedAt: string; lastSeenAt: string; sessionId: string; userAgent: string | null; ipAddress: string | null; current: boolean }>
  >([]);
  const [deviceLabel, setDeviceLabel] = useState('');
  const [devicePassword, setDevicePassword] = useState('');
  const [deviceCode, setDeviceCode] = useState('');
  const [passkeys, setPasskeys] = useState<Array<{ id: string; label: string; deviceType: string; backedUp: boolean; createdAt: string; lastUsedAt: string | null }>>([]);
  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [passkeyPassword, setPasskeyPassword] = useState('');
  const [passkeyCode, setPasskeyCode] = useState('');

  async function loadTrustedDevices() {
    const result = await averon.trustedDevices();
    setTrustedDevices(result.devices);
  }

  async function trustCurrentDevice() {
    setBusy('trust-device');
    setError('');
    setMessage('');
    try {
      await averon.trustCurrentDevice(deviceLabel.trim(), devicePassword, deviceCode || undefined);
      setDeviceLabel('');
      setDevicePassword('');
      setDeviceCode('');
      setMessage('Устройство отмечено доверенным.');
      await loadTrustedDevices();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось добавить доверенное устройство');
    } finally {
      setBusy('');
    }
  }

  async function revokeTrustedDevice(id: string) {
    setBusy(id);
    setError('');
    setMessage('');
    try {
      await averon.revokeTrustedDevice(id);
      setMessage('Доверие к устройству отозвано.');
      await loadTrustedDevices();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отозвать доверие');
    } finally {
      setBusy('');
    }
  }

  async function load() {
    setError('');
    try {
      const [result, twoFactor, emailResult, eventResult, passkeyResult] = await Promise.all([
        averon.sessions(),
        averon.twoFactorStatus(),
        averon.emailStatus(),
        averon.securityEvents(30),
        averon.passkeys(),
      ]);
      setSessions(result);
      setTwoFactorEnabled(twoFactor.enabled);
      setRemainingRecoveryCodes(twoFactor.remainingRecoveryCodes ?? 0);
      setEmail({ email: emailResult.email, verified: emailResult.verified });
      setSecurityEvents(eventResult.events);
      setPasskeys(passkeyResult.passkeys);
      await loadTrustedDevices();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось загрузить сеансы');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    averonSession
      .restore()
      .then((user) => {
        if (!user) throw new Error('Сессия завершена. Войдите снова.');
        return load();
      })
      .catch((reason) => active && setError(reason instanceof Error ? reason.message : 'Не удалось восстановить сессию'));
    return () => {
      active = false;
    };
  }, []);

  function decodeCredentialData(value: string): ArrayBuffer {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0)).buffer;
  }
  function encodeCredentialData(value: ArrayBuffer): string {
    const bytes = new Uint8Array(value);
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).split('+').join('-').split('/').join('_').replace(/=+$/, '');
  }
  async function addPasskey() {
    setBusy('passkey-add');
    setError('');
    setMessage('');
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('Этот браузер не поддерживает Passkeys.');
      const options = await averon.passkeyRegistrationOptions(passkeyPassword, passkeyCode || undefined, passkeyLabel.trim());
      const publicKey: PublicKeyCredentialCreationOptions = {
        ...options,
        challenge: decodeCredentialData(options.challenge),
        user: { ...options.user, id: decodeCredentialData(options.user.id) },
        excludeCredentials: options.excludeCredentials?.map((item: { id: string; type?: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }) => ({
          ...item,
          id: decodeCredentialData(item.id),
        })),
      };
      const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
      if (!credential) throw new Error('Регистрация Passkey отменена.');
      const response = credential.response as AuthenticatorAttestationResponse;
      await averon.verifyPasskeyRegistration(
        {
          id: credential.id,
          rawId: encodeCredentialData(credential.rawId),
          type: credential.type,
          authenticatorAttachment: credential.authenticatorAttachment,
          response: {
            clientDataJSON: encodeCredentialData(response.clientDataJSON),
            attestationObject: encodeCredentialData(response.attestationObject),
            transports: response.getTransports ? response.getTransports() : [],
          },
          clientExtensionResults: credential.getClientExtensionResults(),
        },
        passkeyLabel.trim(),
      );
      setPasskeyLabel('');
      setPasskeyPassword('');
      setPasskeyCode('');
      setPasskeys((await averon.passkeys()).passkeys);
      setMessage('Passkey добавлен. Теперь можно входить без пароля.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось добавить Passkey');
    } finally {
      setBusy('');
    }
  }
  async function removePasskey(id: string) {
    setBusy(id);
    setError('');
    setMessage('');
    try {
      await averon.removePasskey(id);
      setPasskeys((await averon.passkeys()).passkeys);
      setMessage('Passkey удалён.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось удалить Passkey');
    } finally {
      setBusy('');
    }
  }

  async function regenerateRecoveryCodes() {
    setBusy('recovery-codes');
    setError('');
    setMessage('');
    setRecoveryCodes([]);
    try {
      const result = await averon.regenerateRecoveryCodes(recoveryPassword, recoveryTotpCode);
      setRecoveryCodes(result.recoveryCodes);
      setRemainingRecoveryCodes(result.remainingRecoveryCodes);
      setRecoveryPassword('');
      setRecoveryTotpCode('');
      setMessage('Резервные коды обновлены. Старые коды больше не работают. Сохрани новый список сейчас.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось обновить резервные коды');
    } finally {
      setBusy('');
    }
  }

  async function beginTwoFactorSetup() {
    setError('');
    setMessage('');
    setRecoveryCodes([]);
    try {
      const result = await averon.setupTwoFactor();
      setTotpSecret(result.secret);
      setTotpUri(result.otpauthUri);
      setTotpCode('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось начать настройку 2FA');
    }
  }

  async function confirmTwoFactor() {
    setBusy('2fa-enable');
    setError('');
    setMessage('');
    try {
      const result = await averon.enableTwoFactor(totpCode.trim());
      setTwoFactorEnabled(true);
      setRecoveryCodes(result.recoveryCodes);
      setTotpSecret('');
      setTotpUri('');
      setTotpCode('');
      setMessage('Двухфакторная защита включена. Сохрани резервные коды сейчас.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось включить 2FA');
    } finally {
      setBusy('');
    }
  }

  async function disableTwoFactor() {
    setBusy('2fa-disable');
    setError('');
    setMessage('');
    try {
      await averon.disableTwoFactor(disablePassword, totpCode.trim());
      setTwoFactorEnabled(false);
      setDisablePassword('');
      setTotpCode('');
      setRecoveryCodes([]);
      setRemainingRecoveryCodes(0);
      setMessage('Двухфакторная защита отключена.');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отключить 2FA');
    } finally {
      setBusy('');
    }
  }

  async function sendVerification() {
    setBusy('email-verify');
    setError('');
    setMessage('');
    try {
      const result = await averon.sendVerificationEmail();
      setMessage(result.alreadyVerified ? 'Этот адрес уже подтверждён.' : 'Письмо для подтверждения отправлено. Проверь почту и папку «Спам».');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось отправить письмо');
    } finally {
      setBusy('');
    }
  }

  async function changeEmail() {
    setBusy('email-change');
    setError('');
    setMessage('');
    try {
      await averon.requestEmailChange(newEmail.trim(), emailPassword, emailCode || undefined);
      setMessage('Ссылка подтверждения отправлена на новый адрес. Почта изменится только после перехода по ссылке. После подтверждения потребуется войти заново.');
      setNewEmail('');
      setEmailPassword('');
      setEmailCode('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось запросить смену почты');
    } finally {
      setBusy('');
    }
  }

  async function changePassword() {
    setBusy('password');
    setError('');
    setMessage('');
    if (newPassword !== confirmPassword) {
      setError('Новые пароли не совпадают.');
      setBusy('');
      return;
    }
    try {
      await averon.changePassword(currentPassword, newPassword, passwordCode || undefined);
      setMessage('Пароль изменён. Все сеансы завершены, войди заново.');
      await averonSession.signOut();
      window.location.replace('/auth');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось изменить пароль');
      setBusy('');
    }
  }

  async function revoke(id: string) {
    setBusy(id);
    setError('');
    setMessage('');
    try {
      const result = await averon.revokeSession(id);
      if (result.current) {
        await averonSession.signOut();
        window.location.replace('/auth');
        return;
      }
      setMessage('Сеанс завершён.');
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось завершить сеанс');
    } finally {
      setBusy('');
    }
  }

  async function activateSecurityHold() {
    setBusy('security-hold');
    setError('');
    setMessage('');
    try {
      await averon.activateSecurityHold(holdPassword, holdCode || undefined);
      setHoldPassword('');
      setHoldCode('');
      await averonSession.signOut();
      window.location.replace('/auth');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось включить режим повышенной защиты');
      setBusy('');
    }
  }

  async function revokeAllSessions() {
    setBusy('all-sessions');
    setError('');
    setMessage('');
    try {
      const result = await averon.revokeAllSessions(revokeAllPassword, revokeAllCode || undefined);
      setMessage('Завершено сеансов: ' + result.revoked + '. Выполняется выход из аккаунта.');
      setRevokeAllPassword('');
      setRevokeAllCode('');
      await averonSession.signOut();
      window.location.replace('/auth');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось завершить все сеансы');
      setBusy('');
    }
  }

  async function revokeOthers() {
    setBusy('others');
    setError('');
    setMessage('');
    try {
      const result = await averon.revokeOtherSessions();
      setMessage(`Завершено сеансов: ${result.revoked}`);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Не удалось завершить остальные сеансы');
    } finally {
      setBusy('');
    }
  }

  return (
    <main className="min-h-screen bg-[#111318] text-[#eef0f6]">
      <header className="flex items-center justify-between border-b border-white/10 px-5 py-3">
        <a href="/averon" className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-[#4e70ff] to-[#9b55e8] font-black italic">AV</span>
          <span className="font-bold tracking-[0.18em]">AVERON</span>
        </a>
        <nav className="flex gap-2">
          <a href="/averon/profile" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
            Профиль
          </a>
          <a href="/averon/privacy" className="rounded-lg border border-white/15 px-3 py-2 text-sm text-white/70 hover:bg-white/10">
            Приватность
          </a>
        </nav>
      </header>
      <section className="mx-auto max-w-3xl p-5 md:p-10">
        <h1 className="text-2xl font-bold">Безопасность аккаунта</h1>
        <a href="/averon/security/notifications" className="mt-3 inline-flex rounded-lg border border-[#7186ff]/40 px-3 py-2 text-sm text-[#c5ceff] hover:bg-[#7186ff]/10">
          Центр уведомлений безопасности →
        </a>
        <p className="mb-6 mt-2 text-sm text-white/45">Устройства и активные сеансы, в которых открыт твой аккаунт.</p>
        {error && <div className="mb-4 rounded-lg border border-red-400/25 bg-red-500/10 p-3 text-sm text-red-200">{error}</div>}
        {message && <div className="mb-4 rounded-lg border border-emerald-400/20 bg-emerald-500/10 p-3 text-sm text-emerald-200">{message}</div>}
        <section className="mb-5 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <h2 className="font-semibold">Электронная почта</h2>
          <p className="mt-1 text-xs text-white/40">Адрес аккаунта и подтверждение владения почтовым ящиком.</p>
          {email && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
              <span className="break-all">{email.email}</span>
              <span className={email.verified ? 'rounded-full bg-emerald-500/15 px-2 py-1 text-xs text-emerald-200' : 'rounded-full bg-amber-500/15 px-2 py-1 text-xs text-amber-200'}>
                {email.verified ? 'Подтверждена' : 'Не подтверждена'}
              </span>
            </div>
          )}
          {email && !email.verified && (
            <button onClick={sendVerification} disabled={busy !== ''} className="mt-3 rounded-lg border border-[#7186ff]/40 px-3 py-2 text-sm text-[#c5ceff] disabled:opacity-40">
              {busy === 'email-verify' ? 'Отправляем…' : 'Отправить письмо подтверждения'}
            </button>
          )}
          <div className="mt-4 border-t border-white/10 pt-4">
            <div className="text-sm font-medium">Изменить адрес</div>
            <p className="mt-1 text-xs text-white/40">Старый адрес останется активным, пока ты не подтвердишь новый. Все сеансы будут завершены после подтверждения.</p>
            <div className="mt-3 space-y-3">
              <input
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                type="email"
                autoComplete="email"
                placeholder="Новый адрес электронной почты"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <input
                value={emailPassword}
                onChange={(e) => setEmailPassword(e.target.value)}
                type="password"
                autoComplete="current-password"
                placeholder="Текущий пароль для подтверждения"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              {twoFactorEnabled && (
                <input
                  value={emailCode}
                  onChange={(e) => setEmailCode(e.target.value)}
                  inputMode="numeric"
                  placeholder="Код 2FA"
                  className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
                />
              )}
              <button
                onClick={changeEmail}
                disabled={busy !== '' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail.trim()) || !emailPassword || (twoFactorEnabled && !/^\d{6}$/.test(emailCode))}
                className="rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-2 text-sm font-semibold disabled:opacity-40"
              >
                {busy === 'email-change' ? 'Отправляем…' : 'Запросить смену почты'}
              </button>
            </div>
          </div>
        </section>
        <section className="mb-5 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <h2 className="font-semibold">Смена пароля</h2>
          <p className="mt-1 text-xs text-white/40">После смены пароля AVERON завершит все активные сеансы на всех устройствах.</p>
          <div className="mt-4 space-y-3">
            <input
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              type="password"
              autoComplete="current-password"
              placeholder="Текущий пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            <input
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              type="password"
              autoComplete="new-password"
              placeholder="Новый пароль, минимум 12 символов"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            <input
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              type="password"
              autoComplete="new-password"
              placeholder="Повтори новый пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            {twoFactorEnabled && (
              <input
                value={passwordCode}
                onChange={(e) => setPasswordCode(e.target.value)}
                inputMode="numeric"
                placeholder="Код 2FA"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
            )}
            <button
              onClick={changePassword}
              disabled={busy !== '' || currentPassword.length === 0 || newPassword.length < 12 || confirmPassword.length === 0 || (twoFactorEnabled && !passwordCode.trim())}
              className="rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-2 text-sm font-semibold disabled:opacity-40"
            >
              {busy === 'password' ? 'Меняем…' : 'Изменить пароль и завершить сеансы'}
            </button>
          </div>
        </section>
        <section className="mb-5 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="font-semibold">Двухфакторная аутентификация (TOTP)</div>
              <div className="mt-1 text-xs text-white/40">Код из приложения-аутентификатора при каждом новом входе.</div>
            </div>
            <span className={twoFactorEnabled ? 'rounded-full bg-emerald-500/15 px-2 py-1 text-xs text-emerald-200' : 'rounded-full bg-white/10 px-2 py-1 text-xs text-white/50'}>
              {twoFactorEnabled ? 'Включена' : 'Выключена'}
            </span>
          </div>
          {!twoFactorEnabled && !totpSecret && (
            <button onClick={beginTwoFactorSetup} className="mt-4 rounded-lg border border-[#7186ff]/40 px-3 py-2 text-sm text-[#c5ceff] hover:bg-[#7186ff]/10">
              Настроить 2FA
            </button>
          )}
          {!twoFactorEnabled && totpSecret && (
            <div className="mt-4 space-y-3">
              <p className="text-sm text-white/65">Добавь AVERON в Google Authenticator, Aegis или другое приложение. Можно отсканировать URI через QR-генератор или ввести ключ вручную:</p>
              <div className="break-all rounded-lg bg-black/25 p-3 font-mono text-sm select-all">{totpSecret}</div>
              <div className="break-all text-xs text-white/35">{totpUri}</div>
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                inputMode="numeric"
                placeholder="6-значный код из приложения"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <button
                onClick={confirmTwoFactor}
                disabled={busy !== '' || !/^\d{6}$/.test(totpCode)}
                className="rounded-lg bg-gradient-to-r from-[#4e70ff] to-[#8659e8] px-4 py-2 text-sm font-semibold disabled:opacity-40"
              >
                {busy === '2fa-enable' ? 'Проверяем…' : 'Подтвердить и включить'}
              </button>
            </div>
          )}
          {twoFactorEnabled && (
            <div className="mt-4 space-y-3">
              <input
                value={disablePassword}
                onChange={(e) => setDisablePassword(e.target.value)}
                type="password"
                placeholder="Текущий пароль"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="Код из приложения"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
              <button
                onClick={disableTwoFactor}
                disabled={busy !== '' || !disablePassword || !totpCode.trim()}
                className="rounded-lg border border-red-400/30 px-4 py-2 text-sm text-red-200 hover:bg-red-500/10 disabled:opacity-40"
              >
                {busy === '2fa-disable' ? 'Отключаем…' : 'Отключить 2FA'}
              </button>
            </div>
          )}
          {twoFactorEnabled && (
            <div className="mt-4 border-t border-white/10 pt-4">
              <div className="font-medium">Резервные коды восстановления</div>
              <p className="mt-1 text-xs leading-5 text-white/45">
                Осталось действующих кодов: <span className="font-semibold text-white/80">{remainingRecoveryCodes}</span>. Каждый код работает один раз. При перевыпуске все предыдущие коды сразу
                становятся недействительными.
              </p>
              <div className="mt-3 space-y-3">
                <input
                  value={recoveryPassword}
                  onChange={(e) => setRecoveryPassword(e.target.value)}
                  type="password"
                  autoComplete="current-password"
                  placeholder="Текущий пароль"
                  className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
                />
                <input
                  value={recoveryTotpCode}
                  onChange={(e) => setRecoveryTotpCode(e.target.value)}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="Текущий 6-значный код 2FA"
                  className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
                />
                <button
                  onClick={regenerateRecoveryCodes}
                  disabled={busy !== '' || !recoveryPassword || !/^\d{6}$/.test(recoveryTotpCode)}
                  className="rounded-lg border border-amber-400/30 px-4 py-2 text-sm text-amber-100 disabled:opacity-40"
                >
                  {busy === 'recovery-codes' ? 'Обновляем…' : 'Перевыпустить резервные коды'}
                </button>
              </div>
            </div>
          )}
          {recoveryCodes.length > 0 && (
            <div className="mt-4 rounded-lg border border-amber-400/25 bg-amber-500/10 p-3">
              <div className="font-semibold text-amber-100">Резервные коды. Сохрани их сейчас!</div>
              <p className="my-2 text-xs text-amber-100/70">Каждый код одноразовый. Повторно показать этот список нельзя.</p>
              <div className="grid grid-cols-2 gap-2 font-mono text-sm text-amber-50">
                {recoveryCodes.map((code) => (
                  <div key={code}>{code}</div>
                ))}
              </div>
              <button onClick={() => navigator.clipboard.writeText(recoveryCodes.join('\n'))} className="mt-3 rounded-lg border border-amber-200/30 px-3 py-2 text-xs text-amber-100">
                Копировать коды
              </button>
            </div>
          )}
        </section>
        <section className="mb-5 rounded-xl border border-violet-400/20 bg-[#171a21] p-4">
          <h2 className="font-semibold text-violet-100">Passkeys / вход без пароля</h2>
          <p className="mt-1 text-xs leading-5 text-white/45">
            Passkey использует биометрию устройства, PIN-код или аппаратный ключ. Закрытый ключ остаётся на устройстве. Если включена 2FA, после Passkey всё равно потребуется второй фактор.
          </p>
          <div className="mt-3 space-y-3">
            <input
              value={passkeyLabel}
              onChange={(e) => setPasskeyLabel(e.target.value)}
              maxLength={80}
              placeholder="Название ключа, например Этот компьютер"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-violet-400"
            />
            <input
              value={passkeyPassword}
              onChange={(e) => setPasskeyPassword(e.target.value)}
              type="password"
              autoComplete="current-password"
              placeholder="Текущий пароль для подтверждения"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-violet-400"
            />
            {twoFactorEnabled && (
              <input
                value={passkeyCode}
                onChange={(e) => setPasskeyCode(e.target.value)}
                inputMode="numeric"
                placeholder="Код 2FA"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-violet-400"
              />
            )}
            <button
              onClick={addPasskey}
              disabled={busy !== '' || !passkeyLabel.trim() || !passkeyPassword || (twoFactorEnabled && !/^\d{6}$/.test(passkeyCode))}
              className="rounded-lg border border-violet-400/40 px-4 py-2 text-sm text-violet-100 disabled:opacity-40"
            >
              {busy === 'passkey-add' ? 'Создаём…' : 'Добавить Passkey'}
            </button>
          </div>
          <div className="mt-4 space-y-2">
            {passkeys.length === 0 ? (
              <p className="text-sm text-white/40">Passkeys пока не добавлены.</p>
            ) : (
              passkeys.map((key) => (
                <div key={key.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-black/20 p-3">
                  <div>
                    <div className="text-sm font-medium">{key.label}</div>
                    <div className="mt-1 text-xs text-white/40">
                      {key.deviceType === 'multiDevice' ? 'Синхронизируемый ключ' : 'Ключ устройства'} · {key.backedUp ? 'резервная копия доступна' : 'без резервной копии'} · добавлен{' '}
                      {date(key.createdAt)}
                    </div>
                    <div className="text-xs text-white/35">Последнее использование: {date(key.lastUsedAt)}</div>
                  </div>
                  <button onClick={() => removePasskey(key.id)} disabled={busy !== ''} className="rounded-lg border border-red-400/25 px-3 py-2 text-xs text-red-200 disabled:opacity-40">
                    {busy === key.id ? 'Удаляем…' : 'Удалить'}
                  </button>
                </div>
              ))
            )}
          </div>
        </section>
        <section className="mb-5 rounded-xl border border-sky-400/20 bg-[#171a21] p-4">
          <h2 className="font-semibold text-sky-100">Защита активных сеансов</h2>
          <p className="mt-1 text-xs leading-5 text-white/50">
            AVERON отслеживает повторное использование уже заменённых refresh-токенов. При таком событии сеанс автоматически отзывается. Изменение IP или типа браузера по отдельности фиксируется и
            отправляет уведомление; если оба признака изменились одновременно, сеанс завершается автоматически. Обычная смена IP сама по себе не отключает тебя от аккаунта.
          </p>
        </section>
        <section className="mb-5 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <h2 className="font-semibold">История безопасности</h2>
          <p className="mt-1 text-xs text-white/40">Последние входы и неудачные попытки авторизации.</p>
          <div className="mt-3 space-y-2">
            {securityEvents.length === 0 ? (
              <p className="text-sm text-white/40">Событий пока нет.</p>
            ) : (
              securityEvents.map((event) => (
                <div key={event.id} className="rounded-lg bg-black/20 p-3">
                  <div className="flex flex-wrap justify-between gap-2 text-sm">
                    <span className="font-medium">
                      {event.eventType === 'new_device_login'
                        ? 'Вход с нового устройства'
                        : event.eventType === 'login_success'
                          ? 'Успешный вход'
                          : event.eventType === 'login_failed'
                            ? 'Неудачная попытка входа'
                            : event.eventType === 'login_blocked'
                              ? 'Вход временно заблокирован'
                              : event.eventType === 'security_hold_activated'
                                ? 'Включён режим повышенной защиты'
                                : event.eventType === 'security_hold_released'
                                  ? 'Режим повышенной защиты снят'
                                  : event.eventType === 'refresh_token_reuse'
                                    ? 'Повторное использование токена, сеанс завершён'
                                    : event.eventType === 'session_ip_changed'
                                      ? 'Изменился IP-адрес сеанса'
                                      : event.eventType === 'session_user_agent_changed'
                                        ? 'Изменился браузер или устройство'
                                        : event.eventType === 'session_anomaly_revoked'
                                          ? 'Подозрительный сеанс автоматически завершён'
                                          : event.eventType === 'login_spray_detected'
                                            ? 'Обнаружена распределённая атака на вход'
                                            : event.eventType === 'login_ip_rate_limited'
                                              ? 'Входы с IP временно ограничены'
                                              : event.eventType === 'login_2fa_failed'
                                                ? 'Неверный код двухфакторной защиты'
                                                : event.eventType === 'login_2fa_challenge_locked'
                                                  ? 'Попытка входа заблокирована после неверных кодов 2FA'
                                                  : event.eventType}
                    </span>
                    <span className="text-xs text-white/40">{date(event.createdAt)}</span>
                  </div>
                  <div className="mt-1 text-xs text-white/40">
                    IP: {event.ipAddress || 'Не определён'} · {deviceName(event.userAgent)}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
        <section className="mb-5 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <h2 className="font-semibold">Доверенные устройства</h2>
          <p className="mt-1 text-xs text-white/40">
            Отмечай знакомые активные сеансы и отзывай доверие, если устройство больше не твоё. Статус не отключает обязательную проверку 2FA при новом входе.
          </p>
          <div className="mt-3 space-y-3">
            <input
              value={deviceLabel}
              onChange={(e) => setDeviceLabel(e.target.value)}
              maxLength={80}
              placeholder="Название устройства, например Домашний ПК"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            <input
              value={devicePassword}
              onChange={(e) => setDevicePassword(e.target.value)}
              type="password"
              autoComplete="current-password"
              placeholder="Текущий пароль для подтверждения"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
            />
            {twoFactorEnabled && (
              <input
                value={deviceCode}
                onChange={(e) => setDeviceCode(e.target.value)}
                inputMode="numeric"
                placeholder="Код 2FA"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-[#7186ff]"
              />
            )}
            <button
              onClick={trustCurrentDevice}
              disabled={busy !== '' || !deviceLabel.trim() || !devicePassword || (twoFactorEnabled && !/^\d{6}$/.test(deviceCode))}
              className="rounded-lg border border-[#7186ff]/40 px-3 py-2 text-sm text-[#c5ceff] disabled:opacity-40"
            >
              {busy === 'trust-device' ? 'Добавляем…' : 'Отметить это устройство доверенным'}
            </button>
          </div>
          <div className="mt-4 space-y-2">
            {trustedDevices.length === 0 ? (
              <p className="text-sm text-white/40">Доверенных устройств пока нет.</p>
            ) : (
              trustedDevices.map((device) => (
                <div key={device.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-black/20 p-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium">
                      {device.label}
                      {device.current && <span className="ml-2 text-xs text-[#bdc8ff]">ТЕКУЩЕЕ</span>}
                    </div>
                    <div className="mt-1 text-xs text-white/40">
                      {deviceName(device.userAgent)} · IP: {device.ipAddress || 'не определён'}
                    </div>
                    <div className="text-xs text-white/35">
                      Доверено: {date(device.trustedAt)} · Активность: {date(device.lastSeenAt)}
                    </div>
                  </div>
                  <button onClick={() => revokeTrustedDevice(device.id)} disabled={busy !== ''} className="rounded-lg border border-red-400/25 px-3 py-2 text-xs text-red-200 disabled:opacity-40">
                    {busy === device.id ? 'Отзываем…' : 'Отозвать доверие'}
                  </button>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="mb-5 rounded-xl border border-amber-400/25 bg-[#171a21] p-4">
          <h2 className="font-semibold text-amber-200">Режим повышенной защиты</h2>
          <p className="mt-1 text-xs leading-5 text-white/50">
            Если заметил чужой вход, потерял устройство или подозреваешь взлом, включи блокировку. Все сеансы будут отозваны, а новые входы и обновление токенов остановятся. Для возврата потребуется
            ссылка сброса пароля на подтверждённую почту и, если включена, проверка 2FA.
          </p>
          {!email?.verified && <p className="mt-2 text-xs text-amber-200">Сначала подтверди адрес электронной почты: без него безопасное восстановление аккаунта невозможно.</p>}
          <div className="mt-3 space-y-3">
            <input
              value={holdPassword}
              onChange={(e) => setHoldPassword(e.target.value)}
              type="password"
              autoComplete="current-password"
              placeholder="Текущий пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-amber-400"
            />
            {twoFactorEnabled && (
              <input
                value={holdCode}
                onChange={(e) => setHoldCode(e.target.value)}
                inputMode="numeric"
                placeholder="Код 2FA"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-amber-400"
              />
            )}
            <button
              onClick={activateSecurityHold}
              disabled={busy !== '' || !email?.verified || !holdPassword || (twoFactorEnabled && !/^\d{6}$/.test(holdCode))}
              className="rounded-lg border border-amber-400/40 px-4 py-2 text-sm text-amber-100 hover:bg-amber-500/10 disabled:opacity-40"
            >
              {busy === 'security-hold' ? 'Блокируем…' : 'Заблокировать аккаунт и завершить все сеансы'}
            </button>
          </div>
        </section>
        <section className="mb-5 rounded-xl border border-red-400/20 bg-[#171a21] p-4">
          <h2 className="font-semibold text-red-200">Аварийный выход со всех устройств</h2>
          <p className="mt-1 text-xs text-white/45">Завершит все активные сеансы, включая текущий. Подтверди действие паролем, а при включённой 2FA ещё и кодом.</p>
          <div className="mt-3 space-y-3">
            <input
              value={revokeAllPassword}
              onChange={(e) => setRevokeAllPassword(e.target.value)}
              type="password"
              autoComplete="current-password"
              placeholder="Текущий пароль"
              className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-red-400"
            />
            {twoFactorEnabled && (
              <input
                value={revokeAllCode}
                onChange={(e) => setRevokeAllCode(e.target.value)}
                inputMode="numeric"
                placeholder="Код 2FA"
                className="w-full rounded-lg border border-white/10 bg-[#101218] px-3 py-3 text-sm outline-none focus:border-red-400"
              />
            )}
            <button
              onClick={revokeAllSessions}
              disabled={busy !== '' || !revokeAllPassword || (twoFactorEnabled && !/^\d{6}$/.test(revokeAllCode))}
              className="rounded-lg border border-red-400/40 px-4 py-2 text-sm text-red-200 hover:bg-red-500/10 disabled:opacity-40"
            >
              {busy === 'all-sessions' ? 'Завершаем все сеансы…' : 'Завершить все сеансы и выйти'}
            </button>
          </div>
        </section>
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-[#171a21] p-4">
          <div>
            <div className="font-semibold">Активные сеансы</div>
            <div className="mt-1 text-xs text-white/40">Текущий сеанс останется открытым.</div>
          </div>
          <button
            onClick={revokeOthers}
            disabled={loading || busy !== '' || sessions.filter((s) => !s.current).length === 0}
            className="rounded-lg border border-red-400/30 px-3 py-2 text-sm text-red-200 hover:bg-red-500/10 disabled:opacity-40"
          >
            {busy === 'others' ? 'Завершаем…' : 'Завершить остальные'}
          </button>
        </div>
        {loading ? (
          <p className="text-sm text-white/40">Загрузка сеансов…</p>
        ) : sessions.length === 0 ? (
          <p className="text-sm text-white/40">Активных сеансов нет.</p>
        ) : (
          <div className="space-y-3">
            {sessions.map((session) => (
              <article key={session.id} className="rounded-xl border border-white/10 bg-[#171a21] p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 font-semibold">
                      {deviceName(session.userAgent)}
                      {session.current && <span className="rounded-full bg-[#7186ff]/15 px-2 py-0.5 text-[10px] font-semibold text-[#bdc8ff]">ЭТО УСТРОЙСТВО</span>}
                    </div>
                    <div className="mt-2 space-y-1 text-xs text-white/45">
                      <div>IP: {session.ipAddress || 'Не определён'}</div>
                      <div>Создан: {date(session.createdAt)}</div>
                      <div>Последняя активность: {date(session.lastUsedAt)}</div>
                      <div>Истекает: {date(session.expiresAt)}</div>
                    </div>
                  </div>
                  <button
                    onClick={() => revoke(session.id)}
                    disabled={busy !== ''}
                    className="rounded-lg border border-red-400/25 px-3 py-2 text-xs text-red-200 hover:bg-red-500/10 disabled:opacity-40"
                  >
                    {busy === session.id ? 'Завершаем…' : session.current ? 'Выйти' : 'Завершить'}
                  </button>
                </div>
              </article>
            ))}
          </div>
        )}
        <p className="mt-5 text-xs leading-5 text-white/35">
          После завершения сеанса обновление токена будет заблокировано сразу. Уже выданный короткоживущий токен доступа может оставаться действительным до 15 минут.
        </p>
      </section>
    </main>
  );
}
