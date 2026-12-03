"""
In-memory rolling-window monitor for flood, message repetition and
coordinated / mass-join attacks. Single-process state (sufficient for the
MVP and cheap hosting). All thresholds come from config.
"""
import time
from collections import defaultdict, deque
from . import config, log


class Monitor:
    def __init__(self):
        # (chat_id, user_id) -> deque of message timestamps
        self.user_msgs = defaultdict(deque)
        # (chat_id, user_id) -> deque of (timestamp, condensed_text)
        self.user_texts = defaultdict(deque)
        # text_hash -> deque of (timestamp, user_id) across the chat
        self.chat_texts = defaultdict(deque)
        # chat_id -> deque of join timestamps
        self.joins = defaultdict(deque)
        # chat_id -> bool (enhanced mode active)
        self.enhanced = {}

    # -- helpers -------------------------------------------------------
    def _trim(self, dq: deque, window: int):
        cutoff = time.time() - window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    # -- per-message recording ----------------------------------------
    def record_message(self, chat_id: int, user_id: int, text: str,
                       condensed: str) -> dict:
        now = time.time()
        ev = {"flood": False, "repeat": False, "coord": False}

        # Flood: count recent messages from this user
        dq = self.user_msgs[(chat_id, user_id)]
        dq.append((now, 0))
        self._trim(dq, config.FLOOD_WINDOW)
        if len(dq) > config.FLOOD_MESSAGES:
            ev["flood"] = True

        # Repetition: identical condensed text from this user
        tdq = self.user_texts[(chat_id, user_id)]
        tdq.append((now, condensed))
        self._trim(tdq, config.REPEAT_WINDOW)
        same = sum(1 for _, t in tdq if t == condensed)
        if same > config.REPEAT_LIMIT:
            ev["repeat"] = True

        # Coordinated spam: same text from distinct users
        cdq = self.chat_texts[(chat_id, condensed)]
        cdq.append((now, user_id))
        self._trim(cdq, config.COORD_SPAM_WINDOW)
        distinct = {u for _, u in cdq}
        if len(distinct) >= config.COORD_SPAM_USERS:
            ev["coord"] = True

        return ev

    # -- joins ---------------------------------------------------------
    def record_join(self, chat_id: int, user_id: int) -> bool:
        now = time.time()
        dq = self.joins[chat_id]
        dq.append((now, user_id))
        self._trim(dq, config.MASS_JOIN_WINDOW)
        if len(dq) >= config.MASS_JOIN_LIMIT:
            if not self.enhanced.get(chat_id):
                self.enhanced[chat_id] = True
                log.warning("Mass-join attack suspected in chat %s", chat_id)
                return True  # first time threshold crossed
        return False

    def is_enhanced(self, chat_id: int) -> bool:
        return bool(self.enhanced.get(chat_id, False))

    def clear_enhanced(self, chat_id: int):
        self.enhanced.pop(chat_id, None)


monitor = Monitor()
