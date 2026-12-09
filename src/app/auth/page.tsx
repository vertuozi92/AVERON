'use client';

import dynamic from 'next/dynamic';
import React, { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';

import * as ipc from '@/main/ipc';
import { averonSession } from '@/services/averon-session';

import AuthHeader from '@/components/auth-header';

import LoginPage from '@/page-components/login';
import RegisterPage from '@/page-components/register';
import ChangeServerPage from '@/page-components/change-server';

const AuthPageComponent: React.FC = React.memo(() => {
  const { t } = useTranslation();
  const [section, setSection] = useState<'register' | 'login' | 'change-server'>('login');
  const isDisplayLoginPage = section === 'login';
  const isDisplayRegisterPage = section === 'register';
  const isDisplayChangeServerPage = section === 'change-server';

  const handleBackToLoginBtnClick = () => {
    setSection('login');
  };

  const handleRegisterBtnClick = () => {
    setSection('register');
  };

  const handleChangeServerBtnClick = () => {
    setSection('change-server');
  };

  const handleGuestBtnClick = () => {
    window.localStorage.setItem('averon-guest-mode', 'true');
    window.location.replace('/averon');
  };

  const handleMinimizeBtnClick = () => {
    ipc.window.minimize();
  };

  const handleCloseBtnClick = () => {
    ipc.window.close();
  };

  useEffect(() => {
    let active = true;
    if (window.localStorage.getItem('averon-guest-mode') === 'true') {
      window.location.replace('/averon');
      return () => {
        active = false;
      };
    }

    averonSession
      .restore()
      .then((user) => {
        if (active && user) window.location.replace('/averon');
      })
      .catch((error) => {
        console.error('AVERON session restore failed:', error);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    ipc.discord.updatePresence({
      details: t('rpc:login-page'),
      state: `${t('rpc:un-login')}`,
      largeImageKey: 'app_icon',
      largeImageText: 'AVERON',
      smallImageKey: 'login_icon',
      smallImageText: t('rpc:login-page'),
      timestamp: Date.now(),
      buttons: [
        {
          label: t('rpc:join-discord-server'),
          url: 'https://discord.gg/adCWzv6wwS',
        },
      ],
    });
  }, [t]);

  return (
    <>
      <AuthHeader onMinimize={handleMinimizeBtnClick} onClose={handleCloseBtnClick} />
      <LoginPage display={isDisplayLoginPage} onRegisterBtnClick={handleRegisterBtnClick} onChangeServerBtnClick={handleChangeServerBtnClick} onGuestBtnClick={handleGuestBtnClick} />
      <RegisterPage display={isDisplayRegisterPage} onBackToLoginBtnClick={handleBackToLoginBtnClick} />
      <ChangeServerPage display={isDisplayChangeServerPage} onBackToLoginBtnClick={handleBackToLoginBtnClick} />
    </>
  );
});

AuthPageComponent.displayName = 'AuthPageComponent';

const AuthPage = dynamic(() => Promise.resolve(AuthPageComponent), { ssr: false });

export default AuthPage;
