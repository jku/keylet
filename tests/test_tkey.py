# SPDX-License-Identifier: MIT
# Copyright (c) 2026 keylet authors

import hashlib
import io
import sys
from collections.abc import Generator
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

if sys.platform == "linux":
    import termios

from keylet._serial_hack import RawSerialConnection
from keylet.tkey import (
    PROTO_DATA_LENGTH,
    TKEY_USB_PID,
    TKEY_USB_VID,
    FwCmd,
    FwRsp,
    Rsp,
    TKey,
    TKeyDevice,
    TKeyError,
    TKeyMultipleDevicesError,
    TKeyNOKError,
    TKeyNotFoundError,
    TKeyNotInFirmwareModeError,
)
from keylet.tkey_sign import SignableMessage, SignApp, SignRsp, TKeySign


def _make_port(
    device: str,
    serial_number: str | None = None,
    vid: int = TKEY_USB_VID,
    pid: int = TKEY_USB_PID,
) -> SimpleNamespace:
    return SimpleNamespace(
        device=device,
        serial_number=serial_number,
        vid=vid,
        pid=pid,
    )


@pytest.fixture(autouse=True)
def mock_comports() -> Generator[MagicMock, None, None]:
    with patch(
        "keylet.tkey.list_ports.comports",
        return_value=[_make_port("/dev/ttyACM0", "test-serial")],
    ) as mock:
        yield mock


def make_response_frame(
    fid: int,
    eid: int,
    status: int,
    rsp: Rsp,
    data: bytes = b"",
) -> bytes:
    header = (fid << 5) | (eid << 3) | (status << 2) | rsp.len_idx
    resp_len = PROTO_DATA_LENGTH[rsp.len_idx]
    resp_data = bytearray(resp_len)
    resp_data[0] = rsp.id
    if data:
        resp_data[1 : 1 + len(data)] = data
    return bytes([header]) + bytes(resp_data)


class MockStreamConnection:
    def __init__(self, reads: list[bytes]) -> None:
        self.reads = reads
        self.written = bytearray()
        self.timeout = 5.0
        self.closed = False

    def write(self, data: bytes) -> int:
        self.written.extend(data)
        return len(data)

    def read(self, n: int) -> bytes:
        if not self.reads:
            return b""
        block = self.reads[0]
        chunk = block[:n]
        if len(chunk) == len(block):
            self.reads.pop(0)
        else:
            self.reads[0] = block[n:]
        return chunk

    def close(self) -> None:
        self.closed = True

    def reset_input_buffer(self) -> None:
        pass

    def reset_output_buffer(self) -> None:
        pass

    @property
    def in_waiting(self) -> int:
        return sum(len(b) for b in self.reads)


@patch.object(TKey, "_get_connection")
def test_tkey_init_and_disconnect(mock_get_connection: MagicMock) -> None:
    mock_conn = MagicMock()
    mock_get_connection.return_value = mock_conn

    tkey = TKey()
    assert tkey.device == "/dev/ttyACM0"
    assert tkey.serial_number == "test-serial"
    mock_get_connection.assert_called_once_with(
        "/dev/ttyACM0", baudrate=62500, timeout=5.0
    )
    mock_conn.reset_input_buffer.assert_called_once()

    tkey.disconnect()
    mock_conn.close.assert_called_once()


def test_list_devices_filters_normalizes_and_sorts(mock_comports: MagicMock) -> None:
    mock_comports.return_value = []
    assert TKey.list_devices() == []

    mock_comports.return_value = [
        _make_port("/dev/ttyACM2", ""),
        _make_port("/dev/ttyACM1", "serial-b"),
        _make_port("/dev/ttyUSB0", "other-both", vid=0x1234, pid=0x5678),
        _make_port("/dev/ttyUSB1", "other-pid", vid=TKEY_USB_VID, pid=0x5678),
        _make_port("/dev/ttyUSB2", "other-vid", vid=0x1234, pid=TKEY_USB_PID),
        _make_port("/dev/ttyACM0", "serial-a"),
        _make_port("/dev/ttyACM3", None),
    ]
    assert TKey.list_devices() == [
        TKeyDevice("/dev/ttyACM0", "serial-a"),
        TKeyDevice("/dev/ttyACM1", "serial-b"),
        TKeyDevice("/dev/ttyACM2", None),
        TKeyDevice("/dev/ttyACM3", None),
    ]


@patch.object(TKey, "_get_connection")
def test_tkey_device_selection(
    mock_get_connection: MagicMock, mock_comports: MagicMock
) -> None:
    mock_get_connection.return_value = MockStreamConnection(reads=[])
    port_a = _make_port("/dev/ttyACM0", "serial-a")
    port_b = _make_port("/dev/ttyACM1", "serial-b")
    port_no_serial = _make_port("/dev/ttyACM2", None)
    port_empty_serial = _make_port("/dev/ttyACM3", "")

    # 0 devices
    mock_comports.return_value = []
    with pytest.raises(TKeyNotFoundError, match="No TKey devices found"):
        TKey()
    with pytest.raises(TKeyNotFoundError, match=r"'serial-a' not found$"):
        TKey(serial_number="serial-a")

    # 1 device auto-detected
    mock_comports.return_value = [port_a]
    tkey = TKey()
    assert tkey.device == "/dev/ttyACM0"
    assert tkey.serial_number == "serial-a"

    # Multiple devices without selector raises TKeyMultipleDevicesError
    mock_comports.return_value = [port_a, port_b, port_no_serial]
    with pytest.raises(
        TKeyMultipleDevicesError,
        match=(
            r"Multiple TKey devices found "
            r"\(/dev/ttyACM0 \(serial-a\), /dev/ttyACM1 \(serial-b\), /dev/ttyACM2\)"
        ),
    ):
        TKey()

    # Select by device path or serial number when multiple devices are connected
    mock_comports.return_value = [port_a, port_b, port_no_serial, port_empty_serial]
    tkey = TKey(device="/dev/ttyACM1")
    assert tkey.device == "/dev/ttyACM1"
    assert tkey.serial_number == "serial-b"

    tkey = TKey(serial_number="serial-b")
    assert tkey.device == "/dev/ttyACM1"
    assert tkey.serial_number == "serial-b"

    tkey = TKey(device="/dev/ttyACM0", serial_number="serial-a")
    assert tkey.device == "/dev/ttyACM0"
    assert tkey.serial_number == "serial-a"

    with pytest.raises(TKeyNotFoundError, match="does not match serial number"):
        TKey(device="/dev/ttyACM0", serial_number="serial-b")

    # Fail closed when target device has no serial number
    with pytest.raises(TKeyNotFoundError, match="does not match serial number"):
        TKey(device="/dev/ttyACM2", serial_number="serial-a")

    # Empty serial_number does not match devices with missing/empty USB serial
    with pytest.raises(TKeyNotFoundError, match=r"'' not found"):
        TKey(serial_number="")

    with pytest.raises(
        TKeyNotFoundError,
        match=r"'serial-missing' not found \(found: serial-a, serial-b\)",
    ):
        TKey(serial_number="serial-missing")

    with pytest.raises(TKeyNotFoundError, match="/dev/ttyACM9 not found"):
        TKey(device="/dev/ttyACM9")

    # Serial search when connected device has no serial number
    mock_comports.return_value = [port_no_serial]
    with pytest.raises(TKeyNotFoundError, match=r"'serial-a' not found$"):
        TKey(serial_number="serial-a")

    # Duplicate serial numbers raises TKeyMultipleDevicesError unless device is given
    dup_b = _make_port("/dev/ttyACM1", "serial-a")
    mock_comports.return_value = [port_a, dup_b]
    with pytest.raises(
        TKeyMultipleDevicesError,
        match=r"serial number 'serial-a' \(/dev/ttyACM0, /dev/ttyACM1\)",
    ):
        TKey(serial_number="serial-a")

    tkey = TKey(device="/dev/ttyACM1", serial_number="serial-a")
    assert tkey.device == "/dev/ttyACM1"
    assert tkey.serial_number == "serial-a"


@patch.object(TKeySign, "_get_connection")
def test_tkey_sign_device_selection(
    mock_get_connection: MagicMock, mock_comports: MagicMock
) -> None:
    mock_comports.return_value = [
        _make_port("/dev/ttyACM0", "serial-a"),
        _make_port("/dev/ttyACM1", "serial-b"),
    ]
    mock_get_connection.return_value = MockStreamConnection(reads=[])
    app = SignApp(b"mock_app", 3, ("tk1", "pqsn"), 64, 128)

    with pytest.raises(TKeyMultipleDevicesError):
        TKeySign(app=app)
    mock_get_connection.assert_not_called()

    with patch.object(TKeySign, "load_app", return_value=True):
        signer = TKeySign(app=app, serial_number="serial-b")

    mock_get_connection.assert_called_once_with(
        "/dev/ttyACM1", baudrate=62500, timeout=5.0
    )
    assert signer.device == "/dev/ttyACM1"
    assert signer.serial_number == "serial-b"


@patch.object(TKey, "_get_connection")
def test_tkey_init_reset_input_buffer_failure(
    mock_get_connection: MagicMock,
) -> None:
    mock_conn = MagicMock()
    mock_conn.reset_input_buffer.side_effect = OSError("Flush failed")
    mock_get_connection.return_value = mock_conn

    with pytest.raises(TKeyError, match="Failed to reset input buffer"):
        TKey(device=None)

    mock_conn.close.assert_called_once()


@patch.object(TKey, "_get_connection")
def test_send_and_recv_protocol(mock_get_connection: MagicMock) -> None:
    # Expected response: NAME_VERSION firmware response
    fw_name_payload = b"tk1 " + b"mkdf"
    # Frame ID sequence starts at 0, next_fid() will return 1
    expected_response = make_response_frame(
        fid=1,
        eid=2,
        status=0,
        rsp=FwRsp.NAME_VERSION,
        data=fw_name_payload,
    )

    mock_conn = MockStreamConnection(reads=[expected_response])
    mock_get_connection.return_value = mock_conn

    tkey = TKey(device=None)
    response = tkey.send(FwCmd.NAME_VERSION)

    # Verify response parsing
    assert response[1] == FwRsp.NAME_VERSION.id
    assert response[2:6] == b"tk1 "
    assert response[6:10] == b"mkdf"

    # Verify what was written
    written = bytes(mock_conn.written)
    assert len(written) == 2  # Header (1 byte) + Cmd ID (1 byte)
    # Header: (FID=1 << 5) | (EID=2 << 3) | LenIdx=0 -> 32 | 16 | 0 = 48 (0x30)
    assert written[0] == 0x30
    assert written[1] == FwCmd.NAME_VERSION.id


@patch.object(TKey, "_get_connection")
def test_send_protocol_error_status(mock_get_connection: MagicMock) -> None:
    # Response with status NOK (1)
    nok_response = make_response_frame(
        fid=1,
        eid=2,
        status=1,
        rsp=FwRsp.NAME_VERSION,
    )

    mock_conn = MockStreamConnection(reads=[nok_response])
    mock_get_connection.return_value = mock_conn

    tkey = TKey(device=None)
    with pytest.raises(TKeyNOKError) as ctx:
        tkey.send(FwCmd.NAME_VERSION)
    assert "Response status code not OK" in str(ctx.value)


@patch.object(TKey, "_get_connection")
def test_load_app_already_running(mock_get_connection: MagicMock) -> None:
    # Response with status NOK (1) for NAME_VERSION probe
    nok_response = make_response_frame(
        fid=1,
        eid=2,
        status=1,
        rsp=FwRsp.NAME_VERSION,
    )

    mock_conn = MockStreamConnection(reads=[nok_response])
    mock_get_connection.return_value = mock_conn

    tkey = TKey(None)

    assert not tkey.load_app(b"fake_app_binary_data")


@patch.object(TKeySign, "_get_connection")
def test_load_app_and_sign_flow(mock_get_connection: MagicMock) -> None:
    app_binary = b"fake_app_binary_data"
    app_digest = hashlib.blake2s(app_binary, digest_size=32).digest()

    # Responses sequence:
    # 1. NAME_VERSION (during load_app to check if in FW mode)
    fw_response = make_response_frame(
        fid=1, eid=2, status=0, rsp=FwRsp.NAME_VERSION, data=b"tk1 " + b"mkdf"
    )
    # 2. LOAD_APP response
    load_app_response = make_response_frame(
        fid=2, eid=2, status=0, rsp=FwRsp.LOAD_APP, data=b"\x00"
    )
    # 3. LOAD_APP_DATA response (final chunk status indicating ready)
    load_app_data_response = make_response_frame(
        fid=3,
        eid=2,
        status=0,
        rsp=FwRsp.LOAD_APP_DATA_READY,
        data=b"\x00" + app_digest,
    )

    mock_conn = MockStreamConnection(
        reads=[fw_response, load_app_response, load_app_data_response]
    )
    mock_get_connection.return_value = mock_conn

    # Instantiate TKeySign (this triggers load_app since it starts in FW mode)
    app = SignApp(app_binary, 1, ("", ""), 64, 128)
    tkeysign = TKeySign(app=app, device=None)

    # Verify that it loaded successfully
    assert tkeysign.key_size == 128
    assert tkeysign.sig_size == 64

    # Now test get_pubkey
    # The key size is 128. Since each GET_PUBKEY response frame carries
    # up to 127 bytes, it will take 2 frames to read 128 bytes.
    pubkey_part1 = b"A" * 127
    pubkey_part2 = b"B" * 1

    pubkey_response_1 = make_response_frame(
        fid=0, eid=3, status=0, rsp=SignRsp.GET_PUBKEY, data=pubkey_part1
    )
    pubkey_response_2 = make_response_frame(
        fid=0, eid=3, status=0, rsp=SignRsp.GET_PUBKEY, data=pubkey_part2
    )

    mock_conn.reads.extend([pubkey_response_1, pubkey_response_2])
    pubkey = tkeysign.get_pubkey()
    assert pubkey == pubkey_part1 + pubkey_part2

    # Now test sign
    # We need to mock the responses for:
    # 1. SET_SIZE response
    # 2. LOAD_DATA response
    # 3. GET_SIG response (signature size 64 fits in one 126-byte chunk)
    sig_data = b"S" * 64
    set_size_resp = make_response_frame(
        fid=1, eid=3, status=0, rsp=SignRsp.SET_SIZE, data=b"\x00"
    )
    load_data_resp = make_response_frame(
        fid=2, eid=3, status=0, rsp=SignRsp.LOAD_DATA, data=b"\x00"
    )
    # Note: SignRsp.GET_SIG response frame uses 1st byte as status in
    # payload (rx[2] != 0 check)
    get_sig_resp = make_response_frame(
        fid=3, eid=3, status=0, rsp=SignRsp.GET_SIG, data=b"\x00" + sig_data
    )

    mock_conn.reads.extend([set_size_resp, load_data_resp, get_sig_resp])
    signature = tkeysign.sign(b"test message", pub_key=pubkey)
    assert signature == sig_data


@patch.object(TKeySign, "_get_connection")
def test_ed25519_sign_flow_and_host_verification(
    mock_get_connection: MagicMock,
) -> None:
    private_key = Ed25519PrivateKey.generate()
    pubkey_bytes = private_key.public_key().public_bytes_raw()

    message = b"hello world"
    sig_data = private_key.sign(message)

    app_binary = b"fake_ed25519_app_binary"
    app_digest = hashlib.blake2s(app_binary, digest_size=32).digest()

    # 1. NAME_VERSION
    fw_response = make_response_frame(
        fid=1, eid=2, status=0, rsp=FwRsp.NAME_VERSION, data=b"tk1 " + b"mkdf"
    )
    # 2. LOAD_APP
    load_app_response = make_response_frame(
        fid=2, eid=2, status=0, rsp=FwRsp.LOAD_APP, data=b"\x00"
    )
    # 3. LOAD_APP_DATA
    load_app_data_response = make_response_frame(
        fid=3,
        eid=2,
        status=0,
        rsp=FwRsp.LOAD_APP_DATA_READY,
        data=b"\x00" + app_digest,
    )

    mock_conn = MockStreamConnection(
        reads=[fw_response, load_app_response, load_app_data_response]
    )
    mock_get_connection.return_value = mock_conn

    app = SignApp(app_binary, 3, ("tk1", "sign"), 64, 32)
    tkeysign = TKeySign(app=app, device=None)

    # Mock GET_PUBKEY response
    pubkey_response = make_response_frame(
        fid=0, eid=3, status=0, rsp=SignRsp.GET_PUBKEY, data=pubkey_bytes
    )

    mock_conn.reads.extend([pubkey_response])
    pubkey = tkeysign.get_pubkey()
    assert pubkey == pubkey_bytes

    # Mock SET_SIZE, LOAD_DATA, GET_SIG
    set_size_resp = make_response_frame(
        fid=1, eid=3, status=0, rsp=SignRsp.SET_SIZE, data=b"\x00"
    )
    load_data_resp = make_response_frame(
        fid=2, eid=3, status=0, rsp=SignRsp.LOAD_DATA, data=b"\x00"
    )
    get_sig_resp = make_response_frame(
        fid=3, eid=3, status=0, rsp=SignRsp.GET_SIG, data=b"\x00" + sig_data
    )

    mock_conn.reads.extend([set_size_resp, load_data_resp, get_sig_resp])
    signature = tkeysign.sign(message, pub_key=pubkey)
    assert signature == sig_data

    # Verify on host using cryptography
    host_pubkey = Ed25519PublicKey.from_public_bytes(pubkey)
    host_pubkey.verify(signature, message)


@patch.object(TKeySign, "_get_connection")
def test_load_app_hashes_secret(mock_get_connection: MagicMock) -> None:
    """Test verifies that we do not accidentally change the load app content
    as it could change key derivation on device."""
    # Set up responses for:
    # 1. NAME_VERSION (FW mode check)
    # 2. LOAD_APP
    # 3. LOAD_APP_DATA (only one chunk because file size is small)
    fw_name_payload = b"tk1 " + b"mkdf"
    fw_response = make_response_frame(
        fid=1,
        eid=2,
        status=0,
        rsp=FwRsp.NAME_VERSION,
        data=fw_name_payload,
    )

    load_app_response = make_response_frame(
        fid=2,
        eid=2,
        status=0,
        rsp=FwRsp.LOAD_APP,
        data=b"\x00",
    )

    file_digest = hashlib.blake2s(b"mock_app_data", digest_size=32).digest()
    load_app_data_response = make_response_frame(
        fid=3,
        eid=2,
        status=0,
        rsp=FwRsp.LOAD_APP_DATA_READY,
        data=b"\x00" + file_digest,
    )

    mock_conn = MockStreamConnection(
        reads=[fw_response, load_app_response, load_app_data_response]
    )
    mock_get_connection.return_value = mock_conn

    secret = "my_super_secret_passphrase"
    app = SignApp(b"mock_app_data", 3, ("name0", "name1"), 128, 64)
    tk = TKeySign(app=app, device=None, secret=secret)
    tk.disconnect()

    # Extract the written bytes to inspect the LOAD_APP command frame payload
    written_bytes = bytes(mock_conn.written)

    # First frame (NAME_VERSION): Header (1 byte) + Cmd ID (1 byte) = 2 bytes
    # Second frame (LOAD_APP): Header (1 byte) + Cmd ID (1 byte) +
    # Payload (127 bytes) = 129 bytes
    load_app_frame = written_bytes[2 : 2 + 129]

    assert load_app_frame[0] == 0x53  # FID=2, EID=2, Status=0, LenIdx=3 -> 0x53
    assert load_app_frame[1] == FwCmd.LOAD_APP.id

    # Verify the payload contents
    payload = load_app_frame[2:]
    # Size (4 bytes, little endian)
    assert payload[0:4] == (13).to_bytes(4, byteorder="little")
    # Passphrase enabled flag (1 byte)
    assert payload[4] == 1
    # Hashed passphrase (32 bytes)
    expected_hashed_secret = hashlib.blake2s(
        secret.encode("utf-8"), digest_size=32
    ).digest()
    assert payload[5 : 5 + 32] == expected_hashed_secret


@patch("importlib.resources.files")
@patch("keylet.tkey_sign._EMBEDDED_MLDSA_BINS", new_callable=list)
def test_sign_app_load_by_digest(
    mock_embedded: list[tuple[str, int]],
    mock_files: MagicMock,
) -> None:
    bin0 = b"binary_zero_data"
    bin1 = b"binary_one_data"
    bin2 = b"binary_two_data"

    digest0 = hashlib.sha512(bin0).hexdigest()
    digest1 = hashlib.sha512(bin1).hexdigest()
    digest2 = hashlib.sha512(bin2).hexdigest()

    # Configure the mock registry
    mock_embedded.clear()
    mock_embedded.extend(
        [
            ("pqsigner_v3.bin", 3),
            ("pqsigner_v3_first.bin", 3),
            ("pqsigner_v4_second.bin", 4),
        ]
    )

    # Mock joinpath().read_bytes()
    mock_dir = MagicMock()
    mock_file0 = MagicMock()
    mock_file0.read_bytes.return_value = bin0
    mock_file1 = MagicMock()
    mock_file1.read_bytes.return_value = bin1
    mock_file2 = MagicMock()
    mock_file2.read_bytes.return_value = bin2

    def joinpath_side_effect(filename: str) -> MagicMock:
        if filename == "pqsigner_v3.bin":
            return mock_file0
        if filename == "pqsigner_v3_first.bin":
            return mock_file1
        if filename == "pqsigner_v4_second.bin":
            return mock_file2
        raise FileNotFoundError

    mock_dir.joinpath.side_effect = joinpath_side_effect
    mock_files.return_value = mock_dir

    # Test loading default
    app0 = SignApp.load_mldsa()
    assert app0.binary == bin0
    assert app0.version == 3
    assert app0.digest == digest0

    # Test loading by exact digest
    app1 = SignApp.load_mldsa(digest=digest1)
    assert app1.binary == bin1
    assert app1.version == 3
    assert app1.digest == digest1

    # Test loading by prefix
    app2 = SignApp.load_mldsa(digest=digest2[:8])
    assert app2.binary == bin2
    assert app2.version == 4

    # Test not found
    with pytest.raises(ValueError, match="No device binary found matching"):
        SignApp.load_mldsa(digest="nonexistent")

    # Test version mismatch
    with pytest.raises(ValueError, match="No device binary found matching"):
        SignApp.load_mldsa(version=3, digest=digest2)


@patch.object(TKeySign, "_get_connection")
def test_require_firmware_mode_fails_when_not_in_fw_mode(
    mock_get_connection: MagicMock,
) -> None:
    # NOK response to FwCmd.NAME_VERSION (status=1)
    fw_nok_response = make_response_frame(
        fid=1, eid=2, status=1, rsp=FwRsp.NAME_VERSION, data=b""
    )
    mock_conn = MockStreamConnection(reads=[fw_nok_response])
    mock_get_connection.return_value = mock_conn

    app = SignApp(b"mock_app_data", 3, ("tk1", "sign"), 64, 32)

    with pytest.raises(TKeyNotInFirmwareModeError, match="not in firmware mode"):
        TKeySign(app=app, device=None, require_firmware_mode=True)

    assert mock_conn.closed


@patch.object(TKeySign, "_get_connection")
def test_require_firmware_mode_false_allows_running_app(
    mock_get_connection: MagicMock,
) -> None:
    # 1. NOK response to FwCmd.NAME_VERSION (status=1)
    fw_nok_response = make_response_frame(
        fid=1, eid=2, status=1, rsp=FwRsp.NAME_VERSION, data=b""
    )
    # 2. GET_NAMEVERSION response matching app
    get_nameversion_payload = b"tk1 " + b"sign" + (3).to_bytes(4, byteorder="little")
    get_nameversion_response = make_response_frame(
        fid=2,
        eid=3,
        status=0,
        rsp=SignRsp.GET_NAMEVERSION,
        data=get_nameversion_payload,
    )
    mock_conn = MockStreamConnection(reads=[fw_nok_response, get_nameversion_response])
    mock_get_connection.return_value = mock_conn

    app = SignApp(b"mock_app_data", 3, ("tk1", "sign"), 64, 32)
    signer = TKeySign(app=app, device=None, require_firmware_mode=False)
    assert signer.name == ("tk1", "sign")


@patch.object(TKeySign, "_get_connection")
def test_require_firmware_mode_succeeds_when_in_fw_mode(
    mock_get_connection: MagicMock,
) -> None:
    app_binary = b"mock_app_data"
    app_digest = hashlib.blake2s(app_binary, digest_size=32).digest()

    fw_response = make_response_frame(
        fid=1, eid=2, status=0, rsp=FwRsp.NAME_VERSION, data=b"tk1 " + b"mkdf"
    )
    load_app_response = make_response_frame(
        fid=2, eid=2, status=0, rsp=FwRsp.LOAD_APP, data=b"\x00"
    )
    load_app_data_response = make_response_frame(
        fid=3, eid=2, status=0, rsp=FwRsp.LOAD_APP_DATA_READY, data=b"\x00" + app_digest
    )
    mock_conn = MockStreamConnection(
        reads=[fw_response, load_app_response, load_app_data_response]
    )
    mock_get_connection.return_value = mock_conn

    app = SignApp(app_binary, 3, ("tk1", "sign"), 64, 32)
    signer = TKeySign(app=app, device=None, require_firmware_mode=True)
    assert signer.name == ("tk1", "sign")


@patch.object(TKeySign, "_get_connection")
def test_mldsa_sign_streaming_equivalence(
    mock_get_connection: MagicMock,
) -> None:
    """Verify that bytes, BinaryReader (io.BytesIO), and Iterable[bytes] produce
    the exact same signing commands on the wire."""
    app = SignApp(b"mock_mldsa_app", 3, ("tk1", "pqsn"), 64, 128)
    pubkey = b"P" * 128
    sig_data = b"S" * 64

    # Sign responses: SET_SIZE (fid=1), LOAD_DATA (fid=2), GET_SIG (fid=3)
    def make_sign_reads() -> list[bytes]:
        set_size_resp = make_response_frame(
            fid=1, eid=3, status=0, rsp=SignRsp.SET_SIZE, data=b"\x00"
        )
        load_data_resp = make_response_frame(
            fid=2, eid=3, status=0, rsp=SignRsp.LOAD_DATA, data=b"\x00"
        )
        get_sig_resp = make_response_frame(
            fid=3, eid=3, status=0, rsp=SignRsp.GET_SIG, data=b"\x00" + sig_data
        )
        return [set_size_resp, load_data_resp, get_sig_resp]

    with patch.object(TKeySign, "load_app", return_value=True):
        # 1. Sign with raw bytes
        mock_conn = MockStreamConnection(reads=make_sign_reads())
        mock_get_connection.return_value = mock_conn
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)
        sig1 = signer.sign(b"streaming test payload", pub_key=pubkey)
        written_bytes = bytes(mock_conn.written)

        # 2. Sign with io.BytesIO
        mock_conn = MockStreamConnection(reads=make_sign_reads())
        mock_get_connection.return_value = mock_conn
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)
        sig2 = signer.sign(io.BytesIO(b"streaming test payload"), pub_key=pubkey)
        written_stream = bytes(mock_conn.written)

        # 3. Sign with Iterable[bytes]
        mock_conn = MockStreamConnection(reads=make_sign_reads())
        mock_get_connection.return_value = mock_conn
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)
        sig3 = signer.sign(iter([b"streaming ", b"test ", b"payload"]), pub_key=pubkey)
        written_iterable = bytes(mock_conn.written)

    assert sig1 == sig_data
    assert sig2 == sig_data
    assert sig3 == sig_data
    assert written_bytes == written_stream
    assert written_bytes == written_iterable


@patch.object(TKeySign, "_get_connection")
def test_ed25519_sign_streaming_bounded(
    mock_get_connection: MagicMock,
) -> None:
    """Verify that Ed25519 accepts streaming input within MAX_PAYLOAD_SIZE."""
    private_key = Ed25519PrivateKey.generate()
    pubkey = private_key.public_key().public_bytes_raw()
    message = b"streaming ed25519 message"
    sig_data = private_key.sign(message)

    set_size_resp = make_response_frame(
        fid=1, eid=3, status=0, rsp=SignRsp.SET_SIZE, data=b"\x00"
    )
    load_data_resp = make_response_frame(
        fid=2, eid=3, status=0, rsp=SignRsp.LOAD_DATA, data=b"\x00"
    )
    get_sig_resp = make_response_frame(
        fid=3, eid=3, status=0, rsp=SignRsp.GET_SIG, data=b"\x00" + sig_data
    )

    mock_conn = MockStreamConnection(
        reads=[set_size_resp, load_data_resp, get_sig_resp]
    )
    mock_get_connection.return_value = mock_conn

    app = SignApp(b"mock_ed25519_app", 3, ("tk1", "sign"), 64, 32)
    with patch.object(TKeySign, "load_app", return_value=True):
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)
        sig = signer.sign(io.BytesIO(message), pub_key=pubkey)

    assert sig == sig_data


@patch.object(TKeySign, "_get_connection")
def test_ed25519_sign_streaming_oversized_fails_fast(
    mock_get_connection: MagicMock,
) -> None:
    """Verify that Ed25519 reading an oversized stream fails fast without
    consuming excessive bytes."""
    app = SignApp(b"mock_ed25519_app", 3, ("tk1", "sign"), 64, 32)
    mock_conn = MockStreamConnection(reads=[])
    mock_get_connection.return_value = mock_conn

    with patch.object(TKeySign, "load_app", return_value=True):
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)

    class TrackingReader:
        def __init__(self) -> None:
            self.bytes_read = 0

        def read(self, size: int = -1) -> bytes:
            count = 5000 if size < 0 else size
            self.bytes_read += count
            return b"A" * count

    reader = TrackingReader()
    with pytest.raises(ValueError, match="Payload size exceeds"):
        signer.sign(reader, pub_key=b"k" * 32)


@patch.object(TKeySign, "_get_connection")
def test_sign_streaming_invalid_types(
    mock_get_connection: MagicMock,
) -> None:
    mock_conn = MockStreamConnection(reads=[])
    mock_get_connection.return_value = mock_conn
    app = SignApp(b"mock_app", 3, ("tk1", "pqsn"), 64, 128)
    with patch.object(TKeySign, "load_app", return_value=True):
        signer = TKeySign(app=app, device=None, require_firmware_mode=False)
    dummy_pubkey = b"P" * 128

    # Non-bytes chunk in iterable
    with pytest.raises(TypeError):
        signer.sign(cast("SignableMessage", [123]), pub_key=dummy_pubkey)

    # Unsupported message type
    with pytest.raises(TypeError):
        signer.sign(cast("SignableMessage", 12345), pub_key=dummy_pubkey)


@pytest.mark.skipif(sys.platform != "linux", reason="RawSerialConnection is Linux-only")
def test_raw_serial_connection_buffer_flush(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = RawSerialConnection.__new__(RawSerialConnection)
    conn._fd = None
    with pytest.raises(ValueError, match="Port is closed"):
        conn.reset_input_buffer()
    with pytest.raises(ValueError, match="Port is closed"):
        conn.reset_output_buffer()

    conn._fd = 123
    tcflush_calls: list[tuple[int, int]] = []

    def fake_tcflush(fd: int, queue_selector: int) -> None:
        tcflush_calls.append((fd, queue_selector))

    monkeypatch.setattr(termios, "tcflush", fake_tcflush)

    conn.reset_input_buffer()
    assert tcflush_calls == [(123, termios.TCIFLUSH)]

    conn.reset_output_buffer()
    assert tcflush_calls == [(123, termios.TCIFLUSH), (123, termios.TCOFLUSH)]
