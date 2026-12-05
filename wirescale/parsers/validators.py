#!/usr/bin/env python3
# encoding:utf-8


import re
from argparse import ArgumentTypeError
from contextlib import redirect_stderr
from io import StringIO
from ipaddress import IPv4Address
from pathlib import Path

from wirescale.communications.common import file_locker, RUN_DIR
from wirescale.communications.messages import ErrorMessages
from wirescale.communications.systemd import Systemd
from wirescale.vpn.commands import wg_show_rc
from wirescale.vpn.tsmanager import TSManager


def check_positive(value):
    value = int(value)
    if value < 0:
        raise ArgumentTypeError(f'{value} is not a non-negative integer')
    return value


def check_peer(value) -> IPv4Address:
    value = value.strip()
    if not value:
        raise ArgumentTypeError('you provided an empty peer')
    print(f"Checking peer '{value}' is correct. This might take some minutes...")
    with file_locker():
        print(f"Start checking peer '{value}'")
        try:
            ip = IPv4Address(value)
        except Exception:
            ip = TSManager.peer_ip(value)
        if ip == TSManager.my_ip():
            raise ArgumentTypeError('you should not connect to your own machine')
        TSManager.peer(ip)  # Checks the IP belongs to somebody
        TSManager.peer_endpoint(ip)  # Checks an endpoint is available
    return ip


def check_existing_conf(value) -> Path:
    # Path.resolve follows '..' and Path.joinpath discards RUN_DIR for absolute values, so keep the lookup confined to RUN_DIR
    if Path(value).is_absolute():
        raise ArgumentTypeError(f"'{value}' must be an interface name, not a path")
    res = RUN_DIR.joinpath(f'{value}.conf').resolve()
    if RUN_DIR.resolve() not in res.parents:
        raise ArgumentTypeError(f"'{value}' must be an interface name, not a path")
    if not res.exists():
        raise ArgumentTypeError(f"file '{res}' does not exist")
    return res


def check_existing_wg_interface(value):
    res = wg_show_rc(value, 'listen-port')
    if res != 0:
        error = ErrorMessages.WG_INTERFACE_MISSING.local.format(interface=value)
        raise ArgumentTypeError(error[7:])
    return value


def check_existing_conf_and_systemd(value) -> str:
    check_existing_wg_interface(value)
    check_existing_conf(value)
    unit = f'autoremove-{value}'
    try:
        with redirect_stderr(StringIO()) as error:
            Systemd.check_active(unit)
    except SystemExit:
        raise ArgumentTypeError(error.getvalue()[7:])
    return value


def interface_name_validator(value):
    regex = r'([a-zA-Z0-9_=+.-]{1,15})'
    if not re.fullmatch(regex, value):
        error = f"'{value}' is not a valid name for a WireGuard interface"
        raise ArgumentTypeError(error)
    return value
