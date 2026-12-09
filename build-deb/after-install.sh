#!/bin/bash

if type update-alternatives 2>/dev/null >&1; then
    if [ -L '/usr/bin/averon' -a -e '/usr/bin/averon' -a "`readlink '/usr/bin/averon'`" != '/etc/alternatives/averon' ]; then
        rm -f '/usr/bin/averon'
    fi
    update-alternatives --install '/usr/bin/averon' 'averon' '/opt/AVERON/averon' 100 || ln -sf '/opt/AVERON/averon' '/usr/bin/averon'
else
    ln -sf '/opt/AVERON/averon' '/usr/bin/averon'
fi

if ! { [[ -L /proc/self/ns/user ]] && unshare --user true; }; then
    chmod 4755 '/opt/AVERON/chrome-sandbox' || true
else
    chmod 4755 '/opt/AVERON/chrome-sandbox' || true
fi

if hash update-mime-database 2>/dev/null; then
    update-mime-database /usr/share/mime || true
fi

if hash update-desktop-database 2>/dev/null; then
    update-desktop-database /usr/share/applications || true
fi

killall averon || true