# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""What-if exploration: flip one answer the image cannot give and compare."""

import heapq
from dataclasses import dataclass, field
from typing import List, Optional

from .engine import Artifact, Engine, Event, Limits, Process, Question, State


@dataclass
class Trace:
    label: str
    events: List[Event]
    stop: str
    artifacts: List[Artifact] = field(default_factory=list)
    question: Optional[Question] = None  # what this branch changed; None for the baseline
    new: List[Event] = field(default_factory=list)  # events no earlier trace showed
    assumed_zero: int = 0
    final: Optional[State] = None  # where the baseline ended, for code that runs after it


def explore(process: Process, start: State, branches: int = 12, depth: int = 3, limits: Optional[Limits] = None) -> List[Trace]:
    """The baseline trace, followed by one trace per flipped answer."""
    known, asked, traces = set(), set(), []
    queue: list = []

    def record(engine: Engine, label: str, question: Optional[Question], level: int) -> None:
        new = []
        for event in engine.events:
            if event.kind != "stop" and event.key() not in known:
                known.add(event.key())
                new.append(event)
        final = engine.snapshot() if question is None else None
        traces.append(Trace(label, engine.events, engine.stop, engine.artifacts, question, new, engine.assumed_zero, final))
        engine.release()
        # The flipped call itself always counts as new, so real progress needs more
        progress = question is None or len(new) > 1
        for index, item in enumerate(engine.questions):
            topic = (item.name, item.target, item.caller, item.choice)
            if level < depth and topic not in asked:
                asked.add(topic)
                # Follow branches that showed something new before shallow leftovers
                heapq.heappush(queue, (0 if question and progress else 1, level, len(traces), index, label, item))

    record(Engine(process, start, limits, explore=branches > 0).run(), "base", None, 0)
    while queue and len(traces) <= branches:
        _, level, _, _, parent, question = heapq.heappop(queue)
        label = str(len(traces)) if parent == "base" else f"{parent}.{len(traces)}"
        engine = Engine(process, question.state, limits)
        record(engine.run(question.choice), label, question, level + 1)
    return traces
