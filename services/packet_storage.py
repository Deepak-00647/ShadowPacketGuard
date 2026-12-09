"""
Buffers parsed local-capture packet records and flushes them in batches.

Hosted ingestion writes authenticated, tenant-owned records directly through
the ingestion API; it does not start a process-wide local capture flusher.
"""
import threading

from models import db, Packet


class PacketStorage:
    def __init__(
        self,
        app,
        batch_size: int = 50,
        flush_interval: float = 0.5,
        start_background: bool = True,
    ):
        self.app = app
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._buffer = []
        self._lock = threading.Lock()
        self._flush_stop = threading.Event()
        self._flush_thread = None

        if start_background:
            self._flush_thread = threading.Thread(
                target=self._flush_loop,
                name="shadowpacketguard-db-flusher",
                daemon=True,
            )
            self._flush_thread.start()

    def add(self, session_id: str, record: dict) -> Packet | None:
        packet_obj_data = dict(record)
        packet_obj_data["session_id"] = session_id

        with self._lock:
            self._buffer.append(packet_obj_data)
            should_flush = len(self._buffer) >= self.batch_size

        if should_flush:
            self.flush()
        return packet_obj_data

    def flush(self) -> int:
        with self._lock:
            if not self._buffer:
                return 0
            batch = self._buffer
            self._buffer = []

        with self.app.app_context():
            try:
                db.session.bulk_insert_mappings(Packet, batch)
                db.session.commit()
            except Exception:
                db.session.rollback()
                with self._lock:
                    self._buffer = batch + self._buffer
                raise
        return len(batch)

    def _flush_loop(self):
        while not self._flush_stop.wait(self.flush_interval):
            try:
                self.flush()
            except Exception:
                # Keep the flusher alive; the next interval retries.
                pass

    def stop(self):
        self._flush_stop.set()
        if self._flush_thread and self._flush_thread.is_alive():
            self._flush_thread.join(timeout=max(1.0, self.flush_interval * 2))
        self.flush()
