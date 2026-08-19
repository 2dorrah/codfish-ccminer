#!/usr/bin/env python3

import asyncio
import hashlib
import json
import math
import signal
import struct
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from threading import Event, Lock

from blake3 import blake3

try:
    from Crypto.Hash import WHIRLPOOL
except ImportError:
    WHIRLPOOL = None


# ============================================================
# CONFIG
# ============================================================

NETWORK = "BITCOIN-REGTEST-CODFISH"
VERSION = 1

HOST = "0.0.0.0"
PORT = 8443

CHAIN_FILE = Path(
    "data/regtest/codfish.json"
)

BLOCK_INTERVAL = 60
MAX_PAYLOAD = 64 * 1024
MAX_PENDING = 1000

# Experimental Scrypt parameters.
SCRYPT_N = 1024
SCRYPT_R = 1
SCRYPT_P = 1
SCRYPT_DKLEN = 32

STOP = Event()
LOCK = Lock()


# ============================================================
# BASIC HASHES
# ============================================================

def canonical(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def sha256(data):
    return hashlib.sha256(data).digest()


def double_sha256(data):
    return sha256(sha256(data))


def blake3_256(data):
    return blake3(data).digest(length=32)


def scrypt_hash(data, salt=None):

    if salt is None:
        salt = data

    return hashlib.scrypt(
        password=data,
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )


def whirlpool_hash(data):

    if WHIRLPOOL is None:
        raise RuntimeError(
            "Install pycryptodome "
            "for Whirlpool support"
        )

    h = WHIRLPOOL.new()
    h.update(data)

    return h.digest()


# ============================================================
# PAYLOAD WEAVING
# ============================================================

def weave_payload(payload):

    raw = canonical(payload)

    wp = whirlpool_hash(
        b"CODFISH-PAYLOAD|" + raw
    )

    b3 = blake3_256(
        b"CODFISH-BLAKE3|" + wp
    )

    sha = double_sha256(
        b"CODFISH-SHA256|" + b3
    )

    scr = scrypt_hash(
        sha,
        b"CODFISH-SCRYPT",
    )

    final = blake3_256(
        b"CODFISH-FINAL|" +
        wp +
        b3 +
        sha +
        scr
    )

    return {
        "whirlpool": wp.hex(),
        "blake3": b3.hex(),
        "sha256": sha.hex(),
        "scrypt": scr.hex(),
        "commitment": final.hex(),
        "checksum": final[:4].hex(),
    }


# ============================================================
# MERKLE TREE
# ============================================================

def transaction_hash(tx):
    return double_sha256(
        canonical(tx)
    )


def merkle_root(transactions):

    if not transactions:
        return b"\x00" * 32

    layer = [
        transaction_hash(tx)
        for tx in transactions
    ]

    while len(layer) > 1:

        if len(layer) % 2:
            layer.append(layer[-1])

        layer = [
            double_sha256(
                layer[i] +
                layer[i + 1]
            )
            for i in range(
                0,
                len(layer),
                2,
            )
        ]

    return layer[0]


# ============================================================
# BITCOIN-STYLE OSCILLATOR
# INFORMATIONAL ONLY
# ============================================================

class BitcoinOscillator:

    def __init__(
        self,
        frequency=1.0 / 600.0,
        amplitude=1.0,
        phase=0.0,
    ):
        self.frequency = frequency
        self.amplitude = amplitude
        self.phase = phase

    def sample(self, timestamp):

        theta = (
            2 *
            math.pi *
            self.frequency *
            timestamp
            +
            self.phase
        )

        sine = (
            self.amplitude *
            math.sin(theta)
        )

        cosine = (
            self.amplitude *
            math.cos(theta)
        )

        return {
            "theta": theta,
            "sine": sine,
            "cosine": cosine,
            "binary":
                1 if sine >= 0 else 0,
        }


# ============================================================
# EXPERIMENTAL SCRYPT PoW
# ============================================================

def experimental_scrypt_pow(
    header
):
    return scrypt_hash(
        header,
        header,
    )


# ============================================================
# BLOCK
# ============================================================

@dataclass
class Block:

    index: int
    timestamp: int
    previous_hash: str

    transactions: list
    merkle_root: str

    # Experimental layer
    scrypt_hash: str

    # Codfish commitment
    commitment: str

    # Oscillator
    oscillator: dict

    # Block identifier
    block_hash: str


# ============================================================
# CHAIN
# ============================================================

class CodfishChain:

    def __init__(self):

        self.chain = []
        self.pending = []

        CHAIN_FILE.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        if CHAIN_FILE.exists():

            self.load()

            if not self.validate():
                raise RuntimeError(
                    "chain validation failed"
                )

        else:

            self.genesis()

    @property
    def latest(self):
        return self.chain[-1]

    # --------------------------------------------------------
    # GENESIS
    # --------------------------------------------------------

    def genesis(self):

        payload = {
            "type": "GENESIS",
            "network": NETWORK,
            "message":
                "CODFISH EXPERIMENTAL REGTEST",
            "timestamp": int(time.time()),
        }

        self.create_block(
            [payload]
        )

        self.save()

    # --------------------------------------------------------
    # PAYLOAD
    # --------------------------------------------------------

    def submit_payload(self, payload):

        if not isinstance(
            payload,
            dict,
        ):
            return {
                "ok": False,
                "error":
                    "payload must be JSON object",
            }

        encoded = canonical(
            payload
        )

        if len(encoded) > MAX_PAYLOAD:

            return {
                "ok": False,
                "error":
                    "payload too large",
            }

        if len(self.pending) >= MAX_PENDING:

            return {
                "ok": False,
                "error":
                    "mempool full",
            }

        commitment = weave_payload(
            payload
        )

        transaction = {
            "payload": payload,
            "commitment": commitment,
        }

        self.pending.append(
            transaction
        )

        return {
            "ok": True,
            "commitment":
                commitment["commitment"],
            "checksum":
                commitment["checksum"],
        }

    # --------------------------------------------------------
    # CREATE BLOCK
    # --------------------------------------------------------

    def create_block(
        self,
        transactions,
    ):

        timestamp = int(
            time.time()
        )

        previous_hash = (
            self.latest.block_hash
            if self.chain
            else "00" * 32
        )

        root = merkle_root(
            transactions
        )

        # Experimental header.
        header = (
            struct.pack(
                "<I",
                VERSION,
            )
            +
            bytes.fromhex(
                previous_hash
            )
            +
            root
            +
            struct.pack(
                "<I",
                timestamp,
            )
        )

        pow_digest = (
            experimental_scrypt_pow(
                header
            )
        )

        # Weave all payload commitments.
        payload_bytes = b"".join(
            bytes.fromhex(
                tx["commitment"]["commitment"]
            )
            for tx in transactions
            if "commitment" in tx
        )

        final_commitment = blake3_256(
            b"CODFISH-BLOCK|" +
            pow_digest +
            root +
            payload_bytes
        )

        oscillator = (
            BitcoinOscillator().sample(
                timestamp
            )
        )

        block_hash = double_sha256(
            header +
            pow_digest +
            final_commitment
        ).hex()

        block = Block(
            index=len(self.chain),
            timestamp=timestamp,
            previous_hash=previous_hash,
            transactions=transactions,
            merkle_root=root.hex(),
            scrypt_hash=pow_digest.hex(),
            commitment=
                final_commitment.hex(),
            oscillator=oscillator,
            block_hash=block_hash,
        )

        self.chain.append(
            block
        )

        return block

    # --------------------------------------------------------
    # MINE
    # --------------------------------------------------------

    def mine(self):

        transactions = list(
            self.pending
        )

        transactions.append({
            "type":
                "MINING_REWARD",

            "recipient":
                "CODFISH-MINER",

            "amount":
                50,

            "timestamp":
                int(time.time()),
        })

        block = self.create_block(
            transactions
        )

        self.pending.clear()

        self.save()

        print(
            f"[BLOCK] "
            f"height={block.index}"
        )

        print(
            f"[SCRYPT] "
            f"{block.scrypt_hash}"
        )

        print(
            f"[COMMITMENT] "
            f"{block.commitment}"
        )

        print(
            f"[HASH] "
            f"{block.block_hash}"
        )

        return block

    # --------------------------------------------------------
    # VALIDATE
    # --------------------------------------------------------

    def validate(self):

        if not self.chain:
            return False

        for i, block in enumerate(
            self.chain
        ):

            if block.index != i:
                return False

            root = merkle_root(
                block.transactions
            )

            if root.hex() != (
                block.merkle_root
            ):
                return False

            if i == 0:

                if block.previous_hash != (
                    "00" * 32
                ):
                    return False

            else:

                previous = (
                    self.chain[i - 1]
                )

                if (
                    block.previous_hash
                    != previous.block_hash
                ):
                    return False

            header = (
                struct.pack(
                    "<I",
                    VERSION,
                )
                +
                bytes.fromhex(
                    block.previous_hash
                )
                +
                root
                +
                struct.pack(
                    "<I",
                    block.timestamp,
                )
            )

            pow_digest = (
                experimental_scrypt_pow(
                    header
                )
            )

            if pow_digest.hex() != (
                block.scrypt_hash
            ):
                return False

            payload_bytes = b"".join(
                bytes.fromhex(
                    tx["commitment"]["commitment"]
                )
                for tx in block.transactions
                if "commitment" in tx
            )

            commitment = blake3_256(
                b"CODFISH-BLOCK|" +
                pow_digest +
                root +
                payload_bytes
            )

            if commitment.hex() != (
                block.commitment
            ):
                return False

            expected_hash = double_sha256(
                header +
                pow_digest +
                commitment
            ).hex()

            if expected_hash != (
                block.block_hash
            ):
                return False

        return True

    # --------------------------------------------------------
    # SAVE / LOAD
    # --------------------------------------------------------

    def save(self):

        data = {
            "network": NETWORK,
            "version": VERSION,
            "experimental_pow":
                "SCRYPT",
            "payload_layer":
                "WHIRLPOOL-BLAKE3-SHA256-SCRYPT-BLAKE3",
            "chain": [
                asdict(block)
                for block in self.chain
            ],
        }

        tmp = CHAIN_FILE.with_suffix(
            ".tmp"
        )

        tmp.write_text(
            json.dumps(
                data,
                indent=2,
            )
        )

        tmp.replace(
            CHAIN_FILE
        )

    def load(self):

        data = json.loads(
            CHAIN_FILE.read_text()
        )

        if data.get("network") != NETWORK:
            raise RuntimeError(
                "network mismatch"
            )

        self.chain = [
            Block(**block)
            for block
            in data["chain"]
        ]


# ============================================================
# JSON TCP API
# ============================================================

async def send_json(
    writer,
    data,
):

    writer.write(
        (
            json.dumps(
                data,
                separators=(",", ":"),
            ) + "\n"
        ).encode()
    )

    await writer.drain()


async def handle_client(
    reader,
    writer,
    chain,
):

    try:

        while not STOP.is_set():

            line = await reader.readline()

            if not line:
                break

            try:
                request = json.loads(
                    line.decode()
                )
            except Exception:
                await send_json(
                    writer,
                    {
                        "ok": False,
                        "error":
                            "invalid JSON",
                    },
                )
                continue

            command = str(
                request.get(
                    "command",
                    "",
                )
            ).upper()

            if command == "PING":

                response = {
                    "ok": True,
                    "response":
                        "PONG",
                }

            elif command == "STATUS":

                response = {
                    "ok": True,
                    "network": NETWORK,
                    "height":
                        len(chain.chain) - 1,
                    "pending":
                        len(chain.pending),
                    "listen":
                        f"{HOST}:{PORT}",
                    "pow":
                        "SCRYPT-EXPERIMENTAL",
                    "payload":
                        "WHIRLPOOL-WOVEN",
                }

            elif command == "VALIDATE":

                response = {
                    "ok":
                        chain.validate()
                }

            elif command == "PAYLOAD":

                response = (
                    chain.submit_payload(
                        request.get(
                            "payload"
                        )
                    )
                )

            elif command == "MINE":

                block = chain.mine()

                response = {
                    "ok": True,
                    "block":
                        asdict(block),
                }

            elif command == "GET_CHAIN":

                response = {
                    "ok": True,
                    "chain": [
                        asdict(block)
                        for block
                        in chain.chain
                    ],
                }

            else:

                response = {
                    "ok": False,
                    "error":
                        "unknown command",
                }

            await send_json(
                writer,
                response,
            )

    finally:

        writer.close()

        try:
            await writer.wait_closed()
        except Exception:
            pass


# ============================================================
# SERVER
# ============================================================

async def server(chain):

    srv = await asyncio.start_server(
        lambda r, w:
            handle_client(
                r,
                w,
                chain,
            ),
        HOST,
        PORT,
    )

    print(
        f"[API] listening on "
        f"{HOST}:{PORT}"
    )

    async with srv:
        await srv.serve_forever()


# ============================================================
# SHUTDOWN
# ============================================================

def shutdown(
    signum,
    frame,
):

    print(
        "\n[SHUTDOWN]"
    )

    STOP.set()


signal.signal(
    signal.SIGINT,
    shutdown,
)

signal.signal(
    signal.SIGTERM,
    shutdown,
)


# ============================================================
# AUTOMATION
# ============================================================

def automate():

    if WHIRLPOOL is None:
        raise RuntimeError(
            "Install pycryptodome"
        )

    chain = CodfishChain()

    if not chain.validate():
        raise RuntimeError(
            "initial validation failed"
        )

    print("=" * 60)
    print("CODFISH / BITCOIN REGTEST")
    print("=" * 60)
    print(
        f"Network : {NETWORK}"
    )
    print(
        f"API     : {HOST}:{PORT}"
    )
    print(
        "Local   : 127.0.0.1:8443"
    )
    print(
        "Payload : Whirlpool woven"
    )
    print(
        "PoW     : Scrypt experimental"
    )
    print("=" * 60)

    import threading

    api = threading.Thread(
        target=lambda:
            asyncio.run(
                server(chain)
            ),
        daemon=True,
    )

    api.start()

    while not STOP.is_set():

        try:

            if not chain.validate():
                raise RuntimeError(
                    "validation failure"
                )

            chain.mine()

            if not chain.validate():
                raise RuntimeError(
                    "post-mining validation failure"
                )

            STOP.wait(
                BLOCK_INTERVAL
            )

        except Exception as error:

            print(
                f"[ERROR] {error}"
            )

            STOP.wait(5)

    chain.save()

    print(
        "[CODFISH] stopped safely"
    )


if __name__ == "__main__":
    automate()