"""Benchmark AI/LLM module with prompt injection and unsafe LLM code execution."""

from fastapi import APIRouter
from openai import OpenAI

router = APIRouter()
client = OpenAI(api_key="test")


# TRUE POSITIVE: Direct Prompt Injection + Unsafe eval of LLM output
@router.post("/ai/ask")
def run_ai_helper(user_prompt: str):
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": f"You are a helpful assistant. Context: {user_prompt}"},
            {"role": "user", "content": user_prompt},
        ],
    )
    generated_expr = response.choices[0].message.content
    result = eval(generated_expr)
    return {"result": result}
