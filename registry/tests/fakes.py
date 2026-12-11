"""Fakes shared by the client-library tests (no broker, no network)."""
import json
import paho.mqtt.client as mqtt


class Info:
    def __init__(self, rc=0):
        self.rc = rc


class Msg:
    def __init__(self, topic, payload):
        self.topic = topic
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")


class FakeClient:
    """Just what the library touches: publish / subscribe / message_callback_add, + deliver() to inject."""
    def __init__(self, rc=0):
        self.published = []      # (topic, payload_dict|str, qos, retain)
        self.subscribed = []
        self.callbacks = {}      # sub -> cb
        self.rc = rc

    def publish(self, topic, payload, qos=0, retain=False):
        try:
            payload = json.loads(payload)
        except Exception:
            pass
        self.published.append((topic, payload, qos, retain))
        return Info(self.rc)

    def subscribe(self, topics, qos=0):
        self.subscribed.append(topics)

    def message_callback_add(self, sub, cb):
        self.callbacks[sub] = cb

    def deliver(self, topic, payload):
        for sub, cb in self.callbacks.items():
            if mqtt.topic_matches_sub(sub, topic):
                cb(self, None, Msg(topic, payload))


PRESENCE = {
    "service_id": "mln-presence", "role": "arm", "domain": "presence", "version": "0.1.3", "host": "host-a",
    "priority": 2, "cadence": "reactive",
    "owns": [{"question": "where is {subject}", "subjects": ["resident", "child", "guest"],
              "state_topic": "home/presence/{subject}", "events_topic": "home/presence/{subject}/events"}],
    "produces": [{"type": "presence.estimate", "level": 1, "schema_version": 1, "freshness_s": 60, "precision": "room"}],
    "consumes": [{"type": "geo.location_ping", "schema_version": 1}, {"type": "phone.focus", "schema_version": 1}],
}
