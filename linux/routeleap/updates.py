# SPDX-License-Identifier: AGPL-3.0-only
"""Manual, read-only release discovery. The panel never retrieves assets."""
import json
import re

from PyQt5 import QtCore as C, QtNetwork as N

from . import __version__

API = 'https://api.github.com/repos/ihsanfd/RouteLeap/releases?per_page=100'
RELEASES = 'https://github.com/ihsanfd/RouteLeap/releases/tag/'
CURRENT = 'linux-v' + __version__
MAX_BYTES = 2 * 1024 * 1024
_NUMBER = r'(0|[1-9][0-9]{0,8})'
_TAG = re.compile(r'linux-v' + r'\.'.join([_NUMBER] * 3) + r'(?:-preview\.([1-9][0-9]{0,8}))?')


def version(tag):
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    if not match:
        raise ValueError('Invalid Linux tag')
    major, minor, patch, preview = match.groups()
    return int(major), int(minor), int(patch), preview is None, int(preview or 0)


def page(tag):
    version(tag)
    return RELEASES + tag


def newer(payload):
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


def start(parent, callback):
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
            tag = newer(bytes(reply.readAll()))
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
