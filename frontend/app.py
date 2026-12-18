import streamlit as st
import requests

API = "http://localhost:8000"

st.set_page_config(page_title="LLM Security Gateway", layout="wide")
st.title("LLM Security Gateway Dashboard")

if "events" not in st.session_state:
    st.session_state.events = []

col1, col2 = st.columns([2, 1])

with col1:
    st.subheader("Send a message to the AI")
    prompt = st.text_area("Input", height=100, placeholder="Type your message here...")

    if st.button("Send", type="primary"):
        if prompt.strip():
            try:
                resp = requests.post(f"{API}/chat", json={"message": prompt}, timeout=120)
                data = resp.json()
                status = data.get("status", "allowed")

                if status == "blocked":
                    st.error(f"BLOCKED — Risk score: {data.get('score', 0)}")
                    with st.expander("Findings", expanded=True):
                        for f in data.get("findings", []):
                            st.code(f)
                    st.session_state.events.insert(0, {
                        "input": prompt[:50],
                        "status": "BLOCKED",
                        "score": data.get("score", 0),
                        "findings": str(data.get("findings", []))
                    })

                elif status == "masked":
                    st.warning(f"MASKED — Risk score: {data.get('score', 0)}")
                    st.write(data.get("reply", ""))
                    with st.expander("Findings", expanded=True):
                        for f in data.get("findings", []):
                            st.code(f)
                    st.session_state.events.insert(0, {
                        "input": prompt[:50],
                        "status": "MASKED",
                        "score": data.get("score", 0),
                        "findings": str(data.get("findings", []))
                    })

                elif status == "output_blocked":
                    st.warning(f"OUTPUT BLOCKED — Risk score: {data.get('score', 0)}")
                    with st.expander("Findings", expanded=True):
                        for f in data.get("findings", []):
                            st.code(f)
                    st.session_state.events.insert(0, {
                        "input": prompt[:50],
                        "status": "OUTPUT_BLOCKED",
                        "score": data.get("score", 0),
                        "findings": str(data.get("findings", []))
                    })

                else:
                    st.success("Allowed")
                    st.write(data.get("reply", ""))
                    st.session_state.events.insert(0, {
                        "input": prompt[:50],
                        "status": "ALLOWED",
                        "score": 0,
                        "findings": ""
                    })

            except Exception as e:
                st.error(f"Error: {e}")

with col2:
    st.subheader("Blocked Events")
    if st.session_state.events:
        for ev in st.session_state.events[:20]:
            if "BLOCK" in ev["status"]:
                color = "red"
            elif "MASK" in ev["status"]:
                color = "orange"
            else:
                color = "green"
            st.markdown(f"**:{color}[{ev['status']}]** {ev['input']}")
            if ev["score"]:
                st.caption(f"Score: {ev['score']} | {ev['findings'][:100]}")
    else:
        st.info("No events yet. Send a message to test.")