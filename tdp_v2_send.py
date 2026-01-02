#!/usr/bin/env python3

import hashlib

import socket
import zlib
import random
import json
import struct
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


import base64


def custom_checksum_v1(data: bytes) -> int:
    """Calculates the custom checksum for TDPD v1 packets."""
    # Ensure data length is a multiple of 4, padding with null bytes if necessary
    if len(data) % 4 != 0:
        data += b"\x00" * (4 - len(data) % 4)

    uint32_sum = 0
    # Process the data in 4-byte (32-bit) chunks
    for i in range(0, len(data), 4):
        # Unpack each chunk as a big-endian unsigned integer
        (chunk,) = struct.unpack("<I", data[i : i + 4])
        uint32_sum += chunk

    # Ensure the result fits within a 32-bit unsigned integer
    return uint32_sum & 0xFFFFFFFF


def create_tdpd_packet(version: int, opcode: int, flag: int, payload: bytes) -> bytes:
    """
    Constructs a valid TDPD packet with the correct checksum.
    """
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes.")

    payload_len = len(payload)

    byte_order = "<" if version == 1 else "!"

    sn = 4  # Random sequence number

    # Pack the header with a 0 for the checksum initially.
    # The format string '!BBBBHHI I' means:
    # ! = Big-endian (network byte order)
    # B = uint8_t, H = uint16_t, I = uint32_t
    header_no_checksum = struct.pack(
        f"{byte_order}BBHHBBI",
        version,  # version
        0,  # reserved
        opcode,  # opcode
        payload_len,  # payloadlength
        flag,  # flag (e.g., 33 for a request)
        0,  # result
        sn,  # sn
    )

    # The checksum is calculated over the header (with a zeroed checksum field) + payload
    # Start with magic bytes
    full_packet_no_checksum = header_no_checksum + b"\x5A\x6B\x7C\x8D" + payload

    # Calculate the checksum based on the version
    if version == 1:
        # checksum = tmp_crc32(bytearray(full_packet_no_checksum))
        checksum = custom_checksum_v1(full_packet_no_checksum)
        # checksum = calculate_checksum(full_packet_no_checksum)
    elif version == 2:
        # zlib.crc32 needs an initial CRC value of 0 to match the C code's output
        checksum = zlib.crc32(full_packet_no_checksum, 0)
    else:
        raise ValueError("Version must be 1 or 2")

    print(
        f"Generated v{version} packet. Payload len: {payload_len}, Checksum: 0x{checksum:08X}"
    )

    # Pack the final header with the correct checksum
    final_header = struct.pack(
        f"{byte_order}BBHHBBII",
        version,  # version
        0,  # reserved
        opcode,  # opcode
        payload_len,  # payloadlength
        flag,  # flag (e.g., 33 for a request)
        0,  # result
        sn,  # sn
        checksum,
    )

    # final_header = header_no_checksum + struct.pack('!I', checksum)
    return final_header + payload


def main():
    # --- Configuration ---
    SOURCE_IP = "192.168.0.1"  # Client IP address
    TARGET_IP = "192.168.0.2"  # IP address of the server
    TARGET_PORT = 20002  # Port the server is listening on
    LOCAL_PORT = 20015  # Port to listen for replies ON
    BUFFER_SIZE = 2048  # Max size of the reply to receive
    TIMEOUT_SECONDS = 5.0  # How long to wait for a reply
    # Your Tapo username for opcode 2
    USERNAME = b""
    OPCODE = 2  # 1 4 8
    # 1: tdpd_build_discovery_app_packet - discovery packet from app
    # 2: tdpd_build_discovery_hub_packet - discovery packet from Tapo hub
    # 4 tdpd_build_discovery_unicast_packet - receiving discovery packet request from unicast
    # 8: tdpd_build_discovery_unicast_packet - receovomg discovery packet response from unicast
    FLAG = 33
    # 33: sync packet flag, checked during unicast
    # 34: discovery_cam packet flag, checked during unicast

    # openssl genrsa -out private_key.pem 2048
    # openssl rsa -in private_key.pem -pubout -out public_key.pem
    rsa_key = ""
    with open("public_key.pem", "r", encoding="utf-8") as f:
        rsa_key = f.read()

    opcode_1_payload = {"params": {"rsa_key": rsa_key}}
    OPCODE_1_PACKET = json.dumps(opcode_1_payload).encode("ascii")
    opcode_2_payload = {
        "params": {
            # tdpd_get_hub_info > check_account
            # owner must be in /cloud_config/bind or /cloud_config/extra_bind
            "owner": hashlib.md5(USERNAME).hexdigest().upper(),
            "auth_type": "SHA256",
            "ip": SOURCE_IP,
            "device_model": "H200",
            "av_cap_ver": 1,
            "device_type": "SMART.TAPOHUB",
            "device_name": "HAA",
            "mac": "PLACEHOLDER_MAC",
            "hub_id": "PLACEHOLDER_ID",
            "max_bound": 22,
            "current_bound": 1,
            "ai_hub_support": 1,
            "storage_media_status": 0,
        }
    }
    OPCODE_2_PACKET = json.dumps(opcode_2_payload).encode("ascii")

    # PACKET = create_tdpd_packet(version=2, opcode=OPCODE, flag=33, payload=OPCODE_1_PACKET)
    PACKET = create_tdpd_packet(
        version=2, opcode=OPCODE, flag=FLAG, payload=OPCODE_2_PACKET
    )
    # PACKET = create_tdpd_packet(version=2, opcode=OPCODE, flag=34, payload=OPCODE_2_PACKET)
    # PACKET = create_tdpd_packet(version=2, opcode=OPCODE, flag=33, payload=OPCODE_2_PACKET)

    print(f"Attempting to send UDP data to {TARGET_IP}:{TARGET_PORT}...")

    try:
        # 1. Create a UDP socket (AF_INET for IPv4, SOCK_DGRAM for UDP)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:

            # 2. Bind the socket to the local port you want to listen on
            # Use '' to bind to all available local interfaces
            sock.bind(("", LOCAL_PORT))
            print(f"Successfully bound to local port {LOCAL_PORT}.")

            # 3. Set a timeout
            sock.settimeout(TIMEOUT_SECONDS)

            # 4. Send the data to the target IP and port
            sock.sendto(PACKET, (TARGET_IP, TARGET_PORT))
            print(
                f"Successfully sent {len(PACKET)} bytes to {TARGET_IP}:{TARGET_PORT}."
            )

            # 5. Listen for a reply
            print(f"Waiting for a reply (timeout in {TIMEOUT_SECONDS}s)...")

            data, addr = sock.recvfrom(BUFFER_SIZE)

            print(f"\n--- Reply Received ---")
            print(f"From: {addr}")
            print(data[16:])

            if OPCODE == 1:
                parsed_data = json.loads(data[16:].decode("utf-8"))
                with open("private_key.pem", "rb") as pem_file:
                    private_key = RSA.import_key(pem_file.read())
                encrypted_aes_key = base64.b64decode(
                    parsed_data["result"]["encrypt_info"]["key"]
                )
                cipher = PKCS1_OAEP.new(private_key)
                decrypted_key = cipher.decrypt(encrypted_aes_key)
                encrypted_data = base64.b64decode(
                    parsed_data["result"]["encrypt_info"]["data"]
                )
                aes_cipher = AES.new(
                    decrypted_key[:16], AES.MODE_CBC, decrypted_key[16:]
                )
                plaintext_padded = aes_cipher.decrypt(encrypted_data)
                print(unpad(plaintext_padded, 16))

    except socket.timeout:
        print(
            f"\nError: Timed out. No reply received within {TIMEOUT_SECONDS} seconds."
        )
    except socket.error as e:
        print(f"\nSocket Error: {e}")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {e}")


if __name__ == "__main__":
    main()
