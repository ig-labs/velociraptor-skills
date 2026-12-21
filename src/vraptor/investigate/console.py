"""Operator console for the existing planner. Only the foreground driver reads stdin."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from contextvars import copy_context
import re
import select
import sys
from time import monotonic
from uuid import uuid4

from vraptor.investigate import actions, answers, automation, console_output, driver, host_action, interaction, planner, views

_BLOCKED = {"action_failed", "authorization_required", "reconcile_required", "error",
            "context_limit", "budget_exhausted", "time_limit"}

# Keep open-ended investigative directions as leads. Explicit /ask and /lead
# always take precedence over the shortcuts for common status questions.
_QUESTION = re.compile(
    r"^(?:what (?:have (?:you|we) (?:found|seen|learned)|did (?:you|we) find|do (?:we|you) know"
    r"|(?:is|are) (?:the |our |your )?(?:current )?(?:status|progress|findings|gaps|open leads|next steps)"
    r"|(?:is|remains) (?:missing|unknown|open|outstanding))|what['’]s (?:the |our )?(?:status|left|next)"
    r"|(?:is there |are there )?any (?:evidence|signs|findings|updates|open leads)"
    r"|(?:have (?:we|you)|has the investigation) (?:found|seen|identified)"
    r"|how (?:is it going|far along)|(?:which|what) (?:hosts|clients|flows|artifacts) (?:were|have|are))\b",
    re.IGNORECASE,
)


class Console:
    def __init__(self, binding, store, *, seconds):
        self.binding = binding
        self.store = store
        self.live = sys.stdin.isatty()
        self.deadline = monotonic() + seconds if seconds is not None else None
        self.last = None
        self.model = None
        self.done = False
        self.model_feedback = False

    @property
    def previous_reply(self):
        return (self.last or {}).get("assessment") or ""

    def _ready(self):
        # Canonical terminal input becomes readable on Enter. A pipe is a
        # turn-by-turn script, so never consume its next response in advance.
        try:
            return sys.stdin.isatty() and bool(select.select([sys.stdin], [], [], 0)[0])
        except (OSError, ValueError, TypeError):
            return False

    def command(self, line):
        """Handle local commands even during clarification, without model or server calls."""
        if line == "/ask" or line.startswith("/ask "):
            self._answer(line[4:].strip())
        elif line == "/status":
            console_output.show_status(views.status(self.store))
        elif line == "/report":
            result = self.last
            if self.store.run().get("workflow"):
                result = automation.summary(self.store, report=True).get("assessment") or result
            if result:
                console_output.show_result(result)
            else:
                interaction.progress("No assessment available yet.")
        elif line == "/help":
            interaction.progress("Type a follow-up to add a lead and continue within the existing scope.")
            interaction.progress("/ask QUESTION   Answer from saved work without scheduling anything")
            interaction.progress("/lead TEXT      Save a direction for the next planner pass")
            interaction.progress("/status   Run and leads     /report   Latest assessment")
            interaction.progress("/retry    Preview a blocked baseline at the idle You > prompt")
            interaction.progress("/continue   Resume work     /exit     Leave the run open")
        elif line == "/retry":
            interaction.progress("Use /retry only at the idle You > prompt.")
        elif line == "/exit":
            self.done = True
        else:
            interaction.progress("Unknown command. Type /help for available commands.")

    def _answer(self, question):
        for line in answers.respond(self.store, question, last=self.last):
            interaction.progress(f"  | {line}")
        interaction.progress("Read-only answer. Use /lead TEXT to investigate further.")

    def _add(self, line):
        if len(line) > actions.TEXT["maxLength"]:
            interaction.progress("Follow-up exceeds 4000 characters. Please shorten it.")
            return False
        receipt = driver.act(self.binding, self.store, action="record_lead", actor="operator",
                             key="console-" + uuid4().hex,
                             inputs={"title": interaction.FOLLOW_UP, "question": line})
        if receipt["status"] != "completed":
            interaction.progress(f"Follow-up was not saved ({receipt['status']}).")
            return False
        interaction.progress(f"Saved follow-up {receipt['result']['lead_id']}.")
        return True

    def _retry(self):
        from vraptor.investigate.cli import _leads

        if not (_leads("run") and sys.stdin.isatty() and sys.stderr.isatty()):
            interaction.progress("Use vraptor investigate run --chat with terminal input and stderr for /retry.")
            return
        if (self.last or {}).get("status") != "action_failed" or not self.store.run().get("workflow"):
            interaction.progress("Only a failed automated baseline is eligible. Check /status.")
            return
        if self.deadline is None or monotonic() >= self.deadline:
            interaction.progress("Time limit reached. Reopen the run for a fresh preview.")
            return
        try:
            interaction.progress("Checking the original baseline against Velociraptor. No collection started.")
            preview = automation.preview_retry(self.binding, self.store)
        except automation.RetryUnavailable as exc:
            interaction.progress(str(exc))
            return
        except KeyboardInterrupt:
            interaction.progress("Preview cancelled.")
            return
        except Exception:
            interaction.progress("Could not verify the original selection. Check the connection and run collect check.")
            return
        if monotonic() >= self.deadline:
            interaction.progress("Preview expired. Reopen the run to try again.")
            return
        if not console_output.show_retry(preview):
            return
        if self._ready():
            interaction.progress("Input arrived before the prompt. Use /retry again and wait for Approval >.")
            return
        interaction.progress("Type RETRY to approve this plan once and resume the investigation. Any other input cancels.")
        print("Approval > ", end="", file=sys.stderr, flush=True)
        try:
            answer = sys.stdin.readline()
        except (KeyboardInterrupt, EOFError):
            answer = ""
        if answer == "RETRY\n" and monotonic() < self.deadline:
            return preview
        interaction.progress("Retry cancelled or expired. No work restarted.")

    def read(self, *, busy):
        """Poll between actions or wait at a turn boundary. Never interrupt a submission."""
        while not self.done and (not busy or self._ready()):
            if not busy:
                print("You > ", end="", file=sys.stderr, flush=True)
            try:
                raw = sys.stdin.readline()
            except (KeyboardInterrupt, EOFError):
                raw = ""
            if not raw:
                self.done = True
                break
            line = raw.strip()
            if not line:
                continue
            if line == "/lead" or line.startswith("/lead "):
                line = line[5:].strip()
                if not line or line.startswith("/") or line == "RETRY":
                    interaction.progress("Use /lead followed by an investigative question or direction.")
                    continue
            elif line.endswith("?") and _QUESTION.match(line):
                self._answer(line)
                continue
            if line == "/retry" and not busy:
                if preview := self._retry():
                    return preview
            elif line == "RETRY":
                interaction.progress("RETRY is only accepted at Approval > after a /retry preview.")
            elif line == "/continue":
                if not busy:
                    return True
                interaction.progress("Investigation already running.")
            elif line.startswith("/"):
                self.command(line)
            elif self.deadline is not None and monotonic() >= self.deadline:
                interaction.progress("Time limit reached. Resume the run to add a follow-up.")
                self.done = True
            elif busy:
                # The current driver already owns the key.
                if self._add(line):
                    return True
            else:
                with self.store.key_lock("deepagents-driver") as held:
                    if not held:
                        interaction.progress("Another driver is active. No follow-up saved.")
                    elif self._add(line):
                        if self.last and self.last["status"] in _BLOCKED:
                            interaction.progress("Queued for the next planner pass. Resolve the blocker before /continue.")
                            continue
                        return True
        return False

    def poll(self):
        accepted, self.model_feedback = self.model_feedback, False
        accepted = self.read(busy=True) or accepted
        if self.done:
            raise planner._Stop("interrupted")
        return accepted

    def during_model(self, handler, request):
        """Keep input on the foreground thread. Settle model usage before dropping stale proposals."""
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(copy_context().run, handler, request)
            notice = monotonic() + 20
            while not self.done and not wait([future], timeout=0.25).done:
                if self.read(busy=True):
                    self.model_feedback = True
                if monotonic() >= notice:
                    interaction.progress("Planner still reviewing evidence. /ask is available.")
                    notice = monotonic() + 20
            return future.result()

    def while_working(self):
        # A foreground exit is not a cancellation. Save all in-flight receipts first.
        if not self.done:
            if self.read(busy=True):
                self.model_feedback = True
            if self.done:
                interaction.progress("Leaving after the active host work finishes. Submitted flows will continue.")

    def run(self, turn, *, inspect_blocker=False):
        interaction.progress(f"Investigation {self.store.root.name} | {self.binding.engagement_id} | /help for commands")
        interaction.progress("Use /ask for immediate answers or /lead for saved follow-ups. Omit secrets.")
        interaction.progress("Messages cannot grant permissions. Use /retry to preview a blocked baseline.")
        request = True
        if inspect_blocker and self.store.run()["status"] == "open":
            saved = automation.summary(self.store)
            if saved.get("stage") in _BLOCKED and saved.get("latest"):
                self.last = automation.summary(self.store, report=True)["assessment"]
                interaction.progress("Saved result. Resolve the blocker before /continue. No work has restarted.")
                console_output.show_result(self.last)
                request = self.read(busy=False)
        first = True
        while request:
            preview = request if isinstance(request, host_action.RetryPreview) else None
            request = True
            try:
                result = turn(console=self, first=first, retry_preview=preview)
            except automation.RetryUnavailable as exc:
                if not preview:
                    raise
                interaction.progress(str(exc))
                request = self.read(busy=False)
                continue
            first = False
            if result["status"] == "operator_feedback":
                continue
            self.last = result
            console_output.show_result(result)
            if self.done or result["status"] in {"interrupted", "in_progress", "run_closed", "run_paused"}:
                break
            request = self.read(busy=False)
        return self.last
