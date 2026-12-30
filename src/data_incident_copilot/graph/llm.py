import re
from typing import TypeVar

from openai import (
    APIConnectionError,
    APITimeoutError,
    AsyncOpenAI,
    InternalServerError,
    RateLimitError,
)
from pydantic import BaseModel
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential_jitter

from data_incident_copilot.config import settings

T = TypeVar("T", bound=BaseModel)

TRANSIENT_ERRORS = (
    RateLimitError,
    APITimeoutError,
    APIConnectionError,
    InternalServerError,
)

# USD per 1M tokens (input, output)
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "gemini-3.5-flash-lite": (0.10, 0.40),
    "gemini-2.5-flash-lite": (0.10, 0.40),
    "gemini-2.5-flash": (0.15, 0.60),
    "gpt-4o-mini": (0.15, 0.60),
}


def estimate_cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    in_price, out_price = MODEL_PRICING_PER_1M.get(model, (0.10, 0.40))
    return round((input_tokens * in_price + output_tokens * out_price) / 1_000_000, 6)


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    match = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, flags=re.DOTALL | re.IGNORECASE)
    return match.group(1).strip() if match else text


class StructuredLLMClient:
    """Thin async OpenAI-compatible client enforcing Pydantic structured outputs with retries."""

    def __init__(
        self,
        client: AsyncOpenAI | None = None,
        model: str = settings.llm_model,
    ) -> None:
        self.model = model
        self._owns_client = client is None
        self.client = client or AsyncOpenAI(
            api_key=settings.llm_api_key,
            base_url=settings.llm_base_url,
            timeout=settings.llm_timeout_seconds,
            max_retries=0,
        )

    async def close(self) -> None:
        if self._owns_client:
            await self.client.close()

    @retry(
        retry=retry_if_exception_type(TRANSIENT_ERRORS),
        wait=wait_exponential_jitter(multiplier=2.0, max=20.0),
        stop=stop_after_attempt(5),
        reraise=True,
    )
    async def parse_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> tuple[T, int, int]:
        completion = await self.client.chat.completions.parse(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format=response_model,
            temperature=0.0,
        )

        in_tok = completion.usage.prompt_tokens if completion.usage else 0
        out_tok = completion.usage.completion_tokens if completion.usage else 0
        msg = completion.choices[0].message

        if msg.parsed is not None:
            parsed = response_model.model_validate(msg.parsed)
        else:
            parsed = response_model.model_validate_json(_strip_json_fences(msg.content or "{}"))

        return parsed, int(in_tok or 0), int(out_tok or 0)