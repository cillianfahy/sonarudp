#!/usr/bin/env python3
import argparse
import binascii
import datetime as dt
import ipaddress
import json
import logging
import math
import os
import queue
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass
from typing import Optional, Tuple, Dict, Any, List

import numpy as np
import snappy

from google.protobuf import any_pb2
from google.protobuf import descriptor_pb2
from google.protobuf import descriptor_pool
from google.protobuf import message_factory
from google.protobuf import timestamp_pb2  # ensure Timestamp is registered in default pool
from google.protobuf.timestamp_pb2 import Timestamp

# Tkinter is only imported when GUI is used to allow headless operation without DISPLAY

RIP2_MAGIC = b"\x82\x73\x80\x50"
DEFAULT_MCAST_ADDR = "224.0.0.96"
DEFAULT_PORT = 4747
RECV_BUFFER_SIZE = 65535


def ns_to_iso8601(ns: int) -> str:
    return dt.datetime.fromtimestamp(ns / 1e9, tz=dt.timezone.utc).isoformat()


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


class Rip2Decoder:
    """
    Implements:
      - RIP2 framing validation
      - CRC32 verification (accepts either LE or BE trailer encoding)
      - Snappy decompression
      - Protobuf dynamic decoding for Packet -> Any -> RangeImage
    """

    def __init__(self) -> None:
        # Use the default pool so well-known types (Any, Timestamp) are available
        self._pool = descriptor_pool.Default()
        # Newer protobuf versions recommend using GetMessageClass(descriptor)
        self._factory = None
        self._register_proto()

        self.PacketMessage = message_factory.GetMessageClass(
            self._pool.FindMessageTypeByName("waterlinked.sonar.protocol.Packet")
        )
        self.RangeImageMessage = message_factory.GetMessageClass(
            self._pool.FindMessageTypeByName("waterlinked.sonar.protocol.RangeImage")
        )
        self.HeaderMessage = message_factory.GetMessageClass(
            self._pool.FindMessageTypeByName("waterlinked.sonar.protocol.Header")
        )

    def _register_proto(self) -> None:
        file_proto = descriptor_pb2.FileDescriptorProto()
        file_proto.name = "waterlinked_sonar_protocol.proto"
        file_proto.package = "waterlinked.sonar.protocol"
        file_proto.syntax = "proto3"
        file_proto.dependency.append("google/protobuf/timestamp.proto")
        file_proto.dependency.append("google/protobuf/any.proto")

        # message Header
        msg_header = file_proto.message_type.add()
        msg_header.name = "Header"
        f = msg_header.field.add()
        f.name = "timestamp"
        f.number = 1
        f.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
        f.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
        f.type_name = ".google.protobuf.Timestamp"
        f = msg_header.field.add()
        f.name = "sequence_id"
        f.number = 2
        f.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
        f.type = descriptor_pb2.FieldDescriptorProto.TYPE_UINT32

        # message RangeImage
        msg_range = file_proto.message_type.add()
        msg_range.name = "RangeImage"
        # header
        f = msg_range.field.add()
        f.name = "header"
        f.number = 1
        f.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
        f.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
        f.type_name = ".waterlinked.sonar.protocol.Header"
        # floats and ints
        def add_field(name, number, type_):
            g = msg_range.field.add()
            g.name = name
            g.number = number
            g.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
            g.type = type_
            return g

        add_field("speed_of_sound", 2, descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT)
        add_field("range", 3, descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT)
        g = add_field("frequency", 4, descriptor_pb2.FieldDescriptorProto.TYPE_UINT32)
        g = add_field("width", 5, descriptor_pb2.FieldDescriptorProto.TYPE_UINT32)
        g = add_field("height", 6, descriptor_pb2.FieldDescriptorProto.TYPE_UINT32)
        add_field("fov_horizontal", 7, descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT)
        add_field("fov_vertical", 8, descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT)
        add_field("image_pixel_scale", 9, descriptor_pb2.FieldDescriptorProto.TYPE_FLOAT)
        # repeated uint32 image_pixel_data = 10;
        f = msg_range.field.add()
        f.name = "image_pixel_data"
        f.number = 10
        f.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
        f.type = descriptor_pb2.FieldDescriptorProto.TYPE_UINT32

        # message Packet
        msg_packet = file_proto.message_type.add()
        msg_packet.name = "Packet"
        f = msg_packet.field.add()
        f.name = "msg"
        f.number = 1
        f.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
        f.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
        f.type_name = ".google.protobuf.Any"

        self._pool.Add(file_proto)

    @dataclass
    class ParsedRangeImage:
        header_timestamp: Optional[Timestamp]
        sequence_id: Optional[int]
        width: int
        height: int
        fov_h: float
        fov_v: float
        pixel_scale: float
        pixels: np.ndarray  # shape (H, W), dtype uint32

    def parse_rip2_packet(self, raw: bytes) -> Tuple[Optional["Rip2Decoder.ParsedRangeImage"], Dict[str, Any]]:
        meta: Dict[str, Any] = {"rip2_valid": False, "crc_ok": False, "decompressed": False, "protobuf_ok": False}

        if len(raw) < 12:
            meta["error"] = "too_short"
            return None, meta
        if raw[0:4] != RIP2_MAGIC:
            meta["error"] = "bad_magic"
            return None, meta
        # Packet length (network order is ambiguous; try big-endian first then little-endian)
        pkt_len_be = struct.unpack(">I", raw[4:8])[0]
        pkt_len_le = struct.unpack("<I", raw[4:8])[0]
        pkt_len = pkt_len_be if pkt_len_be == len(raw) else pkt_len_le
        if pkt_len != len(raw):
            meta["error"] = f"length_mismatch ({pkt_len} != {len(raw)})"
            return None, meta
        meta["rip2_valid"] = True

        crc_trailer = raw[-4:]
        body = raw[:-4]
        computed = binascii.crc32(body) & 0xFFFFFFFF
        # Accept either endianness in trailer
        crc_trailer_le = struct.unpack("<I", crc_trailer)[0]
        crc_trailer_be = struct.unpack(">I", crc_trailer)[0]
        if computed == crc_trailer_le or computed == crc_trailer_be:
            meta["crc_ok"] = True
        else:
            meta["error"] = f"crc_fail ({computed:#010x} != {crc_trailer_le:#010x}/{crc_trailer_be:#010x})"
            return None, meta

        compressed = body[8:]  # after magic and length
        try:
            decompressed = snappy.decompress(compressed)
            meta["decompressed"] = True
        except Exception as e:
            meta["error"] = f"snappy_decompress: {e}"
            return None, meta

        try:
            pkt = self.PacketMessage()
            pkt.ParseFromString(decompressed)
            meta["protobuf_ok"] = True
            # Any unwrap
            any_msg = pkt.msg  # type: ignore[attr-defined]
            type_url = any_msg.type_url
            meta["type_url"] = type_url
            # Expect RangeImage
            ri = self.RangeImageMessage()
            ri.ParseFromString(any_msg.value)
        except Exception as e:
            meta["error"] = f"protobuf_decode: {e}"
            return None, meta

        try:
            width = int(ri.width)
            height = int(ri.height)
            fov_h = float(ri.fov_horizontal)
            fov_v = float(ri.fov_vertical)
            pixel_scale = float(ri.image_pixel_scale)
            # image data
            pixels = np.frombuffer(
                np.array(ri.image_pixel_data, dtype=np.uint32).tobytes(), dtype=np.uint32
            )
            if pixels.size != width * height:
                # try fallback: list directly
                pixels = np.array(list(ri.image_pixel_data), dtype=np.uint32)
            pixels = pixels.reshape((height, width))
            header_timestamp = None
            sequence_id = None
            if ri.HasField("header"):
                sequence_id = int(ri.header.sequence_id)
                # Timestamp as protobuf Timestamp
                if ri.header.HasField("timestamp"):
                    header_timestamp = Timestamp()
                    header_timestamp.seconds = ri.header.timestamp.seconds
                    header_timestamp.nanos = ri.header.timestamp.nanos

            return (
                Rip2Decoder.ParsedRangeImage(
                    header_timestamp=header_timestamp,
                    sequence_id=sequence_id,
                    width=width,
                    height=height,
                    fov_h=fov_h,
                    fov_v=fov_v,
                    pixel_scale=pixel_scale,
                    pixels=pixels,
                ),
                meta,
            )
        except Exception as e:
            meta["error"] = f"rangeimage_extract: {e}"
            return None, meta


class XYZConverter:
    def __init__(self) -> None:
        self._cache: Dict[Tuple[int, int, float, float], Tuple[np.ndarray, np.ndarray]] = {}

    def _get_angles(self, width: int, height: int, fov_h: float, fov_v: float) -> Tuple[np.ndarray, np.ndarray]:
        key = (width, height, fov_h, fov_v)
        if key in self._cache:
            return self._cache[key]
        # compute yaw and pitch in radians for each pixel index
        px = np.linspace(0, width - 1, width, dtype=np.float32)
        py = np.linspace(0, height - 1, height, dtype=np.float32)
        yaw = (px / (width - 1)) * fov_h - (fov_h / 2.0)
        pitch = (py / (height - 1)) * fov_v - (fov_v / 2.0)
        yaw_rad = np.deg2rad(yaw)  # shape (W,)
        pitch_rad = np.deg2rad(pitch)  # shape (H,)
        # make 2D grids
        yaw_grid, pitch_grid = np.meshgrid(yaw_rad, pitch_rad)  # (H, W)
        self._cache[key] = (yaw_grid.astype(np.float32), pitch_grid.astype(np.float32))
        return self._cache[key]

    def to_xyz(self, pixels_uint32: np.ndarray, pixel_scale: float, fov_h: float, fov_v: float) -> np.ndarray:
        h, w = pixels_uint32.shape
        yaw, pitch = self._get_angles(w, h, fov_h, fov_v)
        # radius from pixels
        # Pixels are 16-bit values stored in uint32 per spec; zero = no data
        pixel_values = pixels_uint32.astype(np.float32)
        valid_mask = pixel_values > 0.0
        radius = pixel_values * float(pixel_scale)
        cp = np.cos(pitch)
        x = radius * cp * np.cos(yaw)
        y = radius * cp * np.sin(yaw)
        z = -radius * np.sin(pitch)
        # mask and stack
        x = x[valid_mask]
        y = y[valid_mask]
        z = z[valid_mask]
        if x.size == 0:
            return np.empty((0, 3), dtype=np.float32)
        pts = np.stack((x, y, z), axis=1).astype(np.float32)
        return pts


class UDPReceiver(threading.Thread):
    def __init__(
        self,
        out_queue: "queue.Queue[Tuple[int, bytes]]",
        bind_addr: str,
        port: int,
        iface_ip: Optional[str],
        mcast_group: Optional[str],
        unicast_host: Optional[str],
        stop_event: threading.Event,
        log: logging.Logger,
    ) -> None:
        super().__init__(daemon=True)
        self.out_queue = out_queue
        self.bind_addr = bind_addr
        self.port = port
        self.iface_ip = iface_ip
        self.mcast_group = mcast_group
        self.unicast_host = unicast_host
        self.stop_event = stop_event
        self.log = log
        self.sock: Optional[socket.socket] = None

    def run(self) -> None:
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((self.bind_addr, self.port))

            if self.mcast_group:
                # Join multicast on specified or default interface
                if_ip = "0.0.0.0" if not self.iface_ip else self.iface_ip
                mreq = struct.pack("=4s4s", socket.inet_aton(self.mcast_group), socket.inet_aton(if_ip))
                self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                # Optional: set multicast iface for outbound
                if self.iface_ip:
                    self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(self.iface_ip))
                self.log.info("Joined multicast %s:%d on iface %s", self.mcast_group, self.port, if_ip)
            else:
                self.log.info("Listening unicast on %s:%d", self.bind_addr, self.port)

            self.sock.settimeout(0.5)
            while not self.stop_event.is_set():
                try:
                    # Use recvfrom_into to minimize allocations; still need raw bytes for processing
                    t0_ns = time.time_ns()
                    data, _addr = self.sock.recvfrom(RECV_BUFFER_SIZE)
                    # timestamp as early as possible after recv returns
                    self.out_queue.put((t0_ns, data))
                except socket.timeout:
                    continue
        except Exception as e:
            self.log.exception("UDPReceiver error: %s", e)
        finally:
            if self.sock:
                try:
                    if self.mcast_group:
                        if_ip = "0.0.0.0" if not self.iface_ip else self.iface_ip
                        mreq = struct.pack("=4s4s", socket.inet_aton(self.mcast_group), socket.inet_aton(if_ip))
                        self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_DROP_MEMBERSHIP, mreq)
                except Exception:
                    pass
                try:
                    self.sock.close()
                except Exception:
                    pass


class Simulator(threading.Thread):
    """
    Optional loopback simulator producing RIP2 RangeImage packets for local testing.
    """

    def __init__(self, target_ip: str, target_port: int, log: logging.Logger, period_hz: float = 5.0) -> None:
        super().__init__(daemon=True)
        self.target_ip = target_ip
        self.target_port = target_port
        self.log = log
        self.period = 1.0 / period_hz
        self.stop_event = threading.Event()
        # Build dynamic messages using same decoder
        self.decoder = Rip2Decoder()
        self.RangeImageMessage = self.decoder.RangeImageMessage
        self.PacketMessage = self.decoder.PacketMessage

    def stop(self) -> None:
        self.stop_event.set()

    def _build_packet_bytes(self, seq: int) -> bytes:
        # simple synthetic RangeImage: radial gradient with some zeros
        width, height = 256, 64
        fov_h, fov_v = 90.0, 40.0
        pixel_scale = 0.02  # meters per unit (example)
        arr = np.zeros((height, width), dtype=np.uint32)
        for y in range(height):
            for x in range(width):
                # radial distance in units (simulate 2..50m)
                r = 1000 + int(800 * math.sin((x / width) * 2 * math.pi) * math.cos((y / height) * math.pi))
                if (x + y + seq) % 23 == 0:
                    r = 0
                arr[y, x] = max(0, r)
        # Build RangeImage
        ri = self.RangeImageMessage()
        ri.width = width
        ri.height = height
        ri.fov_horizontal = fov_h
        ri.fov_vertical = fov_v
        ri.image_pixel_scale = float(pixel_scale)
        ri.frequency = 5
        # header
        hdr = ri.header
        now = time.time()
        hdr.timestamp.seconds = int(now)
        hdr.timestamp.nanos = int((now - int(now)) * 1e9)
        hdr.sequence_id = int(seq)
        # pixel data
        ri.image_pixel_data.extend(int(v) for v in arr.ravel())
        # Wrap into Any
        any_msg = any_pb2.Any()
        any_msg.type_url = "type.googleapis.com/waterlinked.sonar.protocol.RangeImage"
        any_msg.value = ri.SerializeToString()
        pkt = self.PacketMessage()
        pkt.msg.CopyFrom(any_msg)
        payload = pkt.SerializeToString()
        compressed = snappy.compress(payload)
        # Build RIP2 framing: magic + length + payload + crc32
        body = RIP2_MAGIC + struct.pack(">I", 12 + len(compressed)) + compressed
        crc = binascii.crc32(body) & 0xFFFFFFFF
        packet = body + struct.pack(">I", crc)
        return packet

    def run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        seq = 0
        self.log.info("Simulator sending RIP2 packets to %s:%d at %.2f Hz", self.target_ip, self.target_port, 1.0 / self.period)
        while not self.stop_event.is_set():
            t_start = time.perf_counter()
            pkt = self._build_packet_bytes(seq)
            try:
                sock.sendto(pkt, (self.target_ip, self.target_port))
            except Exception as e:
                self.log.error("Simulator send error: %s", e)
            seq = (seq + 1) & 0xFFFFFFFF
            dt_sleep = self.period - (time.perf_counter() - t_start)
            if dt_sleep > 0:
                time.sleep(dt_sleep)
        sock.close()


class Processor(threading.Thread):
    def __init__(self, in_queue: "queue.Queue[Tuple[int, bytes]]", out_dir: str, log: logging.Logger, stats: Dict[str, Any]) -> None:
        super().__init__(daemon=True)
        self.in_queue = in_queue
        self.out_dir = out_dir
        self.log = log
        self.stop_event = threading.Event()
        self.decoder = Rip2Decoder()
        self.xyz = XYZConverter()
        self.stats = stats
        self._last_seq_time_ns: Optional[int] = None
        ensure_dir(self.out_dir)

    def stop(self) -> None:
        self.stop_event.set()

    def _write_xyz_and_json(
        self,
        t_recv_ns: int,
        seq_id: Optional[int],
        points_xyz: np.ndarray,
        sidecar: Dict[str, Any],
    ) -> Tuple[str, str]:
        ts_iso = ns_to_iso8601(t_recv_ns).replace(":", "-")
        seq_part = f"_seq{seq_id}" if seq_id is not None else ""
        base = f"{ts_iso}{seq_part}"
        xyz_path = os.path.join(self.out_dir, base + ".xyz")
        json_path = os.path.join(self.out_dir, base + ".json")
        # Write XYZ
        # Avoid Python loops by using numpy formatting
        with open(xyz_path, "w", encoding="utf-8") as f:
            # Each line: x y z
            np.savetxt(f, points_xyz, fmt="%.6f %.6f %.6f")
        # Sidecar JSON
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(sidecar, f, indent=2)
        return xyz_path, json_path

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                t_recv_ns, raw = self.in_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            t_crc_start = time.perf_counter_ns()
            parsed, meta = self.decoder.parse_rip2_packet(raw)
            t_crc_end = time.perf_counter_ns()

            sidecar: Dict[str, Any] = {
                "recv_time_ns": t_recv_ns,
                "recv_time_iso8601_utc": ns_to_iso8601(t_recv_ns),
                "rip2_meta": meta,
                "durations_ns": {},
            }
            if not parsed:
                self.stats["malformed"] += 1
                sidecar["durations_ns"]["parse_total"] = t_crc_end - t_crc_start
                self.log.warning("Malformed packet: %s", meta.get("error", "unknown"))
                continue

            seq_id = parsed.sequence_id
            t_decomp_end = t_crc_end  # included inside parse
            sidecar["durations_ns"]["parse_total"] = t_decomp_end - t_crc_start
            sidecar["sequence_id"] = seq_id
            if parsed.header_timestamp:
                ht = parsed.header_timestamp
                sidecar["sonar_header_timestamp"] = {
                    "seconds": int(ht.seconds),
                    "nanos": int(ht.nanos),
                    "iso8601_utc": dt.datetime.fromtimestamp(ht.seconds + ht.nanos / 1e9, tz=dt.timezone.utc).isoformat(),
                }

            # XYZ conversion
            t_conv_start = time.perf_counter_ns()
            pts = self.xyz.to_xyz(parsed.pixels, parsed.pixel_scale, parsed.fov_h, parsed.fov_v)
            t_conv_end = time.perf_counter_ns()
            sidecar["durations_ns"]["xyz_convert"] = t_conv_end - t_conv_start

            # Write files
            t_io_start = time.perf_counter_ns()
            sidecar["points_total"] = int(parsed.pixels.size)
            sidecar["points_valid"] = int(pts.shape[0])
            xyz_path, json_path = self._write_xyz_and_json(t_recv_ns, seq_id, pts, sidecar)
            t_io_end = time.perf_counter_ns()
            sidecar["durations_ns"]["io_write"] = t_io_end - t_io_start
            sidecar["durations_ns"]["total_processing"] = (t_io_end - t_crc_start)

            # Stats
            self.stats["last_seq"] = seq_id
            self.stats["last_points"] = int(pts.shape[0])
            self.stats["last_latency_ms"] = round((t_io_end - t_crc_start) / 1e6, 3)
            self.stats["written"] += 1
            self.stats["last_files"] = (xyz_path, json_path)


def build_logger(out_dir: str, level: int = logging.INFO) -> logging.Logger:
    ensure_dir(out_dir)
    logger = logging.getLogger("sonarudp")
    logger.setLevel(level)
    logger.handlers.clear()
    ch = logging.StreamHandler(stream=sys.stdout)
    ch.setLevel(level)
    fmt = logging.Formatter("[%(asctime)s] %(levelname)s: %(message)s")
    ch.setFormatter(fmt)
    logger.addHandler(ch)
    # Optional file handler
    try:
        fh = logging.FileHandler(os.path.join(out_dir, "sonarudp.log"))
        fh.setLevel(level)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except Exception:
        pass
    return logger


def run_headless(args: argparse.Namespace) -> None:
    # Create a new mission subfolder on each run
    base_out = os.path.abspath(args.out)
    ensure_dir(base_out)
    mission_name = dt.datetime.utcnow().strftime("mission_%Y%m%dT%H%M%SZ")
    out_dir = os.path.join(base_out, mission_name)
    log = build_logger(out_dir, logging.INFO)
    stats: Dict[str, Any] = {
        "written": 0,
        "malformed": 0,
        "last_seq": None,
        "last_points": 0,
        "last_latency_ms": None,
        "last_files": None,
    }
    q: "queue.Queue[Tuple[int, bytes]]" = queue.Queue(maxsize=128)
    stop_event = threading.Event()

    mcast_group = args.mcast if not args.unicast else None
    bind_addr = "0.0.0.0" if (mcast_group or not args.unicast) else args.unicast
    recv = UDPReceiver(
        out_queue=q,
        bind_addr=bind_addr,
        port=args.port,
        iface_ip=args.iface,
        mcast_group=mcast_group,
        unicast_host=args.unicast,
        stop_event=stop_event,
        log=log,
    )
    proc = Processor(q, out_dir, log, stats)
    recv.start()
    proc.start()

    sim: Optional[Simulator] = None
    if args.simulate:
        sim = Simulator(target_ip="127.0.0.1", target_port=args.port, log=log, period_hz=5.0)
        sim.start()

    log.info("Headless receiving. Mission: %s  Output: %s. Press Ctrl+C to stop.", mission_name, out_dir)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        log.info("Stopping...")
        stop_event.set()
        if sim:
            sim.stop()
        proc.stop()
        recv.join(timeout=2.0)
        proc.join(timeout=2.0)
        if sim:
            sim.join(timeout=2.0)
    log.info("Done. Files written: %d, malformed: %d", stats["written"], stats["malformed"])


def run_gui(args: argparse.Namespace) -> None:
    import tkinter as tk
    from tkinter import filedialog, ttk

    root = tk.Tk()
    root.title("Sonar UDP → XYZ")
    root.geometry("700x420")

    # State
    state = {
        "running": False,
        "recv_thread": None,
        "proc_thread": None,
        "sim_thread": None,
        "queue": None,
        "stop_event": None,
        "stats": None,
        "logger": None,
    }

    out_dir_var = tk.StringVar(value=os.path.abspath(args.out))
    iface_var = tk.StringVar(value=args.iface or "")
    mcast_var = tk.StringVar(value=args.mcast or DEFAULT_MCAST_ADDR)
    port_var = tk.StringVar(value=str(args.port))
    unicast_var = tk.StringVar(value=args.unicast or "")
    simulate_var = tk.BooleanVar(value=bool(args.simulate))

    def choose_dir():
        path = filedialog.askdirectory(initialdir=out_dir_var.get() or os.getcwd())
        if path:
            out_dir_var.set(path)

    # Controls frame
    frm = ttk.Frame(root, padding=10)
    frm.pack(fill=tk.BOTH, expand=True)

    row = 0
    ttk.Label(frm, text="Output directory:").grid(row=row, column=0, sticky="w")
    ttk.Entry(frm, textvariable=out_dir_var, width=60).grid(row=row, column=1, sticky="we")
    ttk.Button(frm, text="Browse", command=choose_dir).grid(row=row, column=2, sticky="we")
    row += 1

    ttk.Label(frm, text="Interface IP:").grid(row=row, column=0, sticky="w")
    ttk.Entry(frm, textvariable=iface_var, width=24).grid(row=row, column=1, sticky="w")
    row += 1

    ttk.Label(frm, text="Multicast group:").grid(row=row, column=0, sticky="w")
    ttk.Entry(frm, textvariable=mcast_var, width=24).grid(row=row, column=1, sticky="w")
    row += 1

    ttk.Label(frm, text="Port:").grid(row=row, column=0, sticky="w")
    ttk.Entry(frm, textvariable=port_var, width=10).grid(row=row, column=1, sticky="w")
    row += 1

    ttk.Label(frm, text="Unicast host (optional):").grid(row=row, column=0, sticky="w")
    ttk.Entry(frm, textvariable=unicast_var, width=24).grid(row=row, column=1, sticky="w")
    row += 1

    ttk.Checkbutton(frm, text="Enable simulator (loopback @ 5 Hz)", variable=simulate_var).grid(row=row, column=1, sticky="w")
    row += 1

    # Status labels
    sep = ttk.Separator(frm)
    sep.grid(row=row, column=0, columnspan=3, sticky="we", pady=6)
    row += 1

    last_seq_lbl = ttk.Label(frm, text="Last seq: -")
    last_seq_lbl.grid(row=row, column=0, sticky="w")
    last_pts_lbl = ttk.Label(frm, text="Points written: -")
    last_pts_lbl.grid(row=row, column=1, sticky="w")
    last_lat_lbl = ttk.Label(frm, text="Latency (ms): -")
    last_lat_lbl.grid(row=row, column=2, sticky="w")
    row += 1

    mission_lbl = ttk.Label(frm, text="Mission: -")
    mission_lbl.grid(row=row, column=0, columnspan=3, sticky="w")
    row += 1

    last_files_lbl = ttk.Label(frm, text="Last files: -")
    last_files_lbl.grid(row=row, column=0, columnspan=3, sticky="w")
    row += 1

    malformed_lbl = ttk.Label(frm, text="Malformed packets: 0")
    malformed_lbl.grid(row=row, column=0, sticky="w")
    written_lbl = ttk.Label(frm, text="Files written: 0")
    written_lbl.grid(row=row, column=1, sticky="w")
    row += 1

    btn = ttk.Button(frm, text="Start")
    btn.grid(row=row, column=0, sticky="we", pady=10)
    stop_btn = ttk.Button(frm, text="Stop", state=tk.DISABLED)
    stop_btn.grid(row=row, column=1, sticky="we", pady=10)
    row += 1

    frm.grid_columnconfigure(1, weight=1)

    def start():
        if state["running"]:
            return
        base_out = os.path.abspath(out_dir_var.get())
        ensure_dir(base_out)
        mission_name = dt.datetime.utcnow().strftime("mission_%Y%m%dT%H%M%SZ")
        out_dir = os.path.join(base_out, mission_name)
        mission_lbl.config(text=f"Mission: {mission_name}")
        logger = build_logger(out_dir)
        stats = {
            "written": 0,
            "malformed": 0,
            "last_seq": None,
            "last_points": 0,
            "last_latency_ms": None,
            "last_files": None,
        }
        q: "queue.Queue[Tuple[int, bytes]]" = queue.Queue(maxsize=128)
        stop_event = threading.Event()
        try:
            port = int(port_var.get())
        except ValueError:
            port = DEFAULT_PORT
            port_var.set(str(port))
        mcast = mcast_var.get().strip() or DEFAULT_MCAST_ADDR
        unicast_host = unicast_var.get().strip() or None
        # If unicast specified, do not join multicast
        mcast_group = None if unicast_host else mcast
        recv = UDPReceiver(
            out_queue=q,
            bind_addr="0.0.0.0",
            port=port,
            iface_ip=(iface_var.get().strip() or None),
            mcast_group=mcast_group,
            unicast_host=unicast_host,
            stop_event=stop_event,
            log=logger,
        )
        proc = Processor(q, out_dir, logger, stats)
        recv.start()
        proc.start()
        sim_thread = None
        if simulate_var.get():
            sim_thread = Simulator(target_ip="127.0.0.1", target_port=port, log=logger, period_hz=5.0)
            sim_thread.start()

        state.update(
            {
                "running": True,
                "recv_thread": recv,
                "proc_thread": proc,
                "sim_thread": sim_thread,
                "queue": q,
                "stop_event": stop_event,
                "stats": stats,
                "logger": logger,
            }
        )
        btn.config(state=tk.DISABLED)
        stop_btn.config(state=tk.NORMAL)

    def stop():
        if not state["running"]:
            return
        stop_event: threading.Event = state["stop_event"]
        recv: UDPReceiver = state["recv_thread"]
        proc: Processor = state["proc_thread"]
        sim: Optional[Simulator] = state["sim_thread"]
        stop_event.set()
        if sim:
            sim.stop()
        proc.stop()
        recv.join(timeout=2.0)
        proc.join(timeout=2.0)
        if sim:
            sim.join(timeout=2.0)
        state.update({"running": False})
        btn.config(state=tk.NORMAL)
        stop_btn.config(state=tk.DISABLED)

    btn.config(command=start)
    stop_btn.config(command=stop)

    def tick_ui():
        if state["running"]:
            stats = state["stats"]
            last_seq_lbl.config(text=f"Last seq: {stats['last_seq']}")
            last_pts_lbl.config(text=f"Points written: {stats['last_points']}")
            last_lat_lbl.config(text=f"Latency (ms): {stats['last_latency_ms']}")
            if stats["last_files"]:
                xyz_path, json_path = stats["last_files"]
                last_files_lbl.config(text=f"Last files: {os.path.basename(xyz_path)}, {os.path.basename(json_path)}")
            malformed_lbl.config(text=f"Malformed packets: {stats['malformed']}")
            written_lbl.config(text=f"Files written: {stats['written']}")
        root.after(200, tick_ui)

    root.protocol("WM_DELETE_WINDOW", lambda: (stop(), root.destroy()))
    tick_ui()
    root.mainloop()


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Water Linked Sonar 3D-15 RIP2 → XYZ writer (per scan) with optional GUI")
    p.add_argument("--out", type=str, default=os.path.join(os.getcwd(), "out"), help="Output directory")
    p.add_argument("--iface", type=str, default=None, help="Local interface IP to join multicast / send (e.g., 192.168.1.20)")
    p.add_argument("--mcast", type=str, default=DEFAULT_MCAST_ADDR, help="Multicast group (default 224.0.0.96)")
    p.add_argument("--port", type=int, default=DEFAULT_PORT, help="UDP port (default 4747)")
    p.add_argument("--unicast", type=str, default=None, help="Unicast sender host (if the sonar is configured to unicast)")
    p.add_argument("--headless", action="store_true", help="Run without GUI")
    p.add_argument("--simulate", action="store_true", help="Run internal simulator (loopback) for testing")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> None:
    args = parse_args(argv)
    if args.headless:
        run_headless(args)
    else:
        run_gui(args)


if __name__ == "__main__":
    main()


