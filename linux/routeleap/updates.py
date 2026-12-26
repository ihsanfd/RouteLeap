# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only GitHub release discovery. Installation requires a separate confirmation."""
import json

from PyQt5 import QtCore as C, QtNetwork as N

from .upgrade import CURRENT, version

API = 'https://api.github.com/repos/ihsanfd/RouteLeap/releases?per_page=100'
RELEASES = 'https://github.com/ihsanfd/RouteLeap/releases/tag/'
MAX_BYTES = 2 * 1024 * 1024
INTERVAL = 12 * 3600


def due(config, now):
    last = config.get('last_check', 0)
    return (config.get('auto_check') is True and type(last) is int and
            (not last or last > now or now - last >= INTERVAL))


def page(tag):
    version(tag)
    return RELEASES + tag


def newer(payload, previews=True):
    if not payload or len(payload) > MAX_BYTES:
        raise ValueError('Release response size')
    entries = json.loads(payload)
    if not isinstance(entries, list) or len(entries) > 100:
        raise ValueError('Unexpected release data')
    tags = []
    for row in entries:
        if not isinstance(row, dict) or row.get('draft') is not False:
            continue
        tag = row.get('tag_name')
        try:
            key = version(tag)
        except ValueError:
            continue
        if row.get('prerelease') is not (not key[3]):
            continue
        if row.get('html_url') == page(tag):
            tags.append((key, tag))
    if not tags:
        raise ValueError('No recognized Linux release')
    if not previews:
        tags = [(key, tag) for key, tag in tags if key[3]]
        if not tags:
            return None
    best, tag = max(tags)
    return tag if best > version(CURRENT) else None


def request():
    req = N.QNetworkRequest(C.QUrl(API))
    req.setRawHeader(b'User-Agent', b'RouteLeap-Linux')
    req.setRawHeader(b'Accept', b'application/vnd.github+json')
    flags = N.QNetworkRequest
    req.setAttribute(flags.RedirectPolicyAttribute, flags.ManualRedirectPolicy)
    for key in (flags.CookieLoadControlAttribute, flags.CookieSaveControlAttribute,
                flags.AuthenticationReuseAttribute):
        req.setAttribute(key, flags.Manual)
    return req


def start(parent, callback, previews=True):
    manager = N.QNetworkAccessManager(parent)
    manager.setProxy(N.QNetworkProxy(N.QNetworkProxy.NoProxy))
    reply = manager.get(request())
    reply.setReadBufferSize(MAX_BYTES + 1)
    timer = C.QTimer(reply)
    timer.setSingleShot(True)
    timer.timeout.connect(reply.abort)

    def limit():
        if reply.bytesAvailable() > MAX_BYTES:
            reply.abort()

    def finish():
        timer.stop()
        try:
            if (reply.error() != N.QNetworkReply.NoError or
                    reply.attribute(N.QNetworkRequest.HttpStatusCodeAttribute) != 200):
                raise ValueError('Unexpected response')
            tag = newer(bytes(reply.readAll()), previews=previews)
        except (ValueError, RecursionError):
            callback(False, None)
        else:
            callback(True, tag)
        finally:
            manager.deleteLater()

    reply.readyRead.connect(limit)
    reply.finished.connect(finish)
    timer.start(12000)
    return reply
