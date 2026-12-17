import argparse
import time

from core.event_bus import EventBus, default_database_path
from core.orchestrator import Orchestrator


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Process locally recorded network events into episodes."
    )
    parser.add_argument("--database", default=str(default_database_path()))
    parser.add_argument("--model", default="qwen2.5:1.5b")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--no-model", action="store_true")
    args = parser.parse_args()
    if args.poll_seconds <= 0:
        parser.error("--poll-seconds must be positive")

    bus = EventBus(args.database)
    orchestrator = Orchestrator(
        bus, model=args.model, use_model=not args.no_model
    )
    print(f"Processing events from {args.database}; model={args.model if not args.no_model else 'disabled'}")
    try:
        while True:
            pending = bus.pending_network_events()
            for event in pending:
                episode = orchestrator.process_network_event(event)
                outcome = "episode_created" if episode else "no_correlated_file_event"
                bus.mark_event_processed(event.event_id, outcome)
                print(f"{event.event_id}: {outcome}")
            if args.once:
                break
            time.sleep(args.poll_seconds)
    finally:
        bus.close()


if __name__ == "__main__":
    main()
