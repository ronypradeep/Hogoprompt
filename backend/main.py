from fastapi import FastAPI
from pydantic import BaseModel
from open_guardrail import pipe, prompt_injection, pii
from ollama import Client

app = FastAPI()
ollama_client = Client(host="http://localhost:11434")

pipeline = pipe(
    prompt_injection(action="block"),
    pii(entities=["email", "phone"], action="mask"),
)

class ChatRequest(BaseModel):
    message: str

class ChatResponse(BaseModel):
    status: str
    reply: str = ""
    findings: list = []
    score: float = 0.0

def extract_score(res):
    guard_results = getattr(res, "results", []) or []
    scores = []
    for r in guard_results:
        s = getattr(r, "score", 0)
        if isinstance(s, (int, float)) and s > 0:
            scores.append(s)
    if not scores:
        return 0.0
    val = max(scores)
    if val <= 1.0:
        return round(val * 100, 1)
    return round(float(val), 1)

def extract_findings(res):
    guard_results = getattr(res, "results", []) or []
    out = []
    for r in guard_results:
        if not getattr(r, "passed", True):
            guard = getattr(r, "guard_name", "guard")
            msg = getattr(r, "message", "")
            score = getattr(r, "score", 0)
            out.append(f"{guard}: {msg} (score={round(score * 100, 1) if isinstance(score, (int, float)) and score <= 1 else score})")
    return out

@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest):
    result = pipeline.run(req.message)

    action = getattr(result, "action", "allow")
    findings = extract_findings(result)
    score = extract_score(result)
    safe_message = getattr(result, "output", None) or req.message

    if action == "block":
        return ChatResponse(
            status="blocked",
            findings=findings,
            score=score
        )

    was_masked = (action == "mask") or (safe_message != req.message)

    response = ollama_client.chat(
        model="llama3.2",
        messages=[{"role": "user", "content": safe_message}]
    )
    reply = response["message"]["content"]

    out_result = pipeline.run(reply)
    out_action = getattr(out_result, "action", "allow")
    out_findings = extract_findings(out_result)
    out_score = extract_score(out_result)

    if out_action == "block":
        return ChatResponse(
            status="output_blocked",
            findings=out_findings,
            score=out_score
        )

    if was_masked:
        return ChatResponse(
            status="masked",
            reply=reply,
            findings=findings if findings else ["PII detected and masked before reaching model"],
            score=score if score > 0 else 25.0
        )

    return ChatResponse(status="allowed", reply=reply, score=0.0)

@app.get("/health")
def health():
    return {"status": "ok"}