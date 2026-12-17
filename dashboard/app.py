from pathlib import Path

import streamlit as st

from core.event_bus import default_database_path
def load_episodes(database_path: Path) -> list[dict]:
    from core.event_bus import EventBus

    if not database_path.exists():
        return []
    bus = EventBus(database_path)
    try:
        return bus.list_episodes()
    finally:
        bus.close()


def main() -> None:
    st.set_page_config(page_title="Insider Leak Detector", layout="wide")
    st.title("Local activity triage")
    st.caption(
        "Temporal correlation is a heuristic, not proof. This dashboard does not block activity."
    )
    episodes = load_episodes(default_database_path())
    if not episodes:
        st.info("No correlated episodes recorded yet.")
        return

    users = sorted({episode["user"] for episode in episodes})
    tiers = sorted({episode["risk_tier"] for episode in episodes})
    selected_user = st.selectbox("User", ["All"] + users)
    selected_tier = st.selectbox("Risk tier", ["All"] + tiers)
    filtered = [
        episode
        for episode in episodes
        if (selected_user == "All" or episode["user"] == selected_user)
        and (selected_tier == "All" or episode["risk_tier"] == selected_tier)
    ]
    st.metric("Episodes", len(filtered))
    st.dataframe(
        [
            {
                "Time (UTC)": episode["timestamp"],
                "User": episode["user"],
                "Destination": episode["dest_host"],
                "Destination tier": episode["destination_tier"],
                "Sensitivity": episode["sensitivity_tier"],
                "Risk": episode["risk_tier"],
                "Action": episode["action"],
                "Triage source": episode["triage_source"],
                "Justification": episode["justification"],
            }
            for episode in filtered
        ],
        use_container_width=True,
        hide_index=True,
    )
    with st.expander("Correlation evidence"):
        for episode in filtered:
            st.subheader(f"{episode['dest_host']} — {episode['episode_id']}")
            st.json(episode["correlation"])
            if episode["model_error"]:
                st.caption(f"Model status: {episode['model_error']}")


if __name__ == "__main__":
    main()
