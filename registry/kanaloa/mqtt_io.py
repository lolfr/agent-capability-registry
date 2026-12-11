"""One paho VERSION2 client: LWT set before connect, re-subscribe in on_connect, callback on every (re)connection."""
from __future__ import annotations

import logging
import threading
from typing import Callable

import paho.mqtt.client as mqtt

log = logging.getLogger("kanaloa.mqtt")


class Bus:
    def __init__(self, host: str, port: int, user: str, password: str | None, client_id: str,
                 subscriptions: list[str], on_message: Callable, will: tuple[str, str] | None = None,
                 on_connected: Callable | None = None):
        self.host, self.port = host, port
        self.subscriptions = list(subscriptions)
        self._on_message = on_message
        self.on_connected = on_connected
        self.connected_once = threading.Event()
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, clean_session=True)
        if password:
            self.client.username_pw_set(user, password)
        self.client.reconnect_delay_set(1, 30)
        if will:
            self.client.will_set(will[0], will[1], qos=1, retain=True)
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_message = self._dispatch

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code != 0:
            log.error("connection refused: %s", reason_code)
            return
        log.info("connected to %s:%s — (re)subscribing to %d topics", self.host, self.port, len(self.subscriptions))
        for t in self.subscriptions:
            client.subscribe(t, qos=1)
        self.connected_once.set()
        if self.on_connected:
            try:
                self.on_connected()
            except Exception:
                log.exception("on_connected")

    def _on_disconnect(self, client, userdata, flags, reason_code, properties=None):
        log.warning("disconnected (%s) — automatic reconnection", reason_code)

    def _dispatch(self, client, userdata, msg):
        try:
            self._on_message(msg.topic, msg.payload, bool(msg.retain))
        except Exception:
            log.exception("handler failed on %s", msg.topic)

    def start(self) -> None:
        self.client.connect_async(self.host, self.port, keepalive=30)
        self.client.loop_start()

    def stop(self) -> None:
        try:
            self.client.disconnect()
        finally:
            self.client.loop_stop()

    def is_connected(self) -> bool:
        return self.client.is_connected()

    def publish(self, topic: str, payload, retain: bool = False, qos: int = 1) -> None:
        info = self.client.publish(topic, payload, qos=qos, retain=retain)
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            log.warning("publish %s rc=%s", topic, info.rc)

    def unsubscribe(self, topic: str) -> None:
        if topic in self.subscriptions:
            self.subscriptions.remove(topic)
        try:
            self.client.unsubscribe(topic)
        except Exception as e:
            log.debug("unsubscribe %s: %s", topic, e)


def matches(sub: str, topic: str) -> bool:
    return mqtt.topic_matches_sub(sub, topic)
