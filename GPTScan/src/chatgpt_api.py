import openai
from typing import List, Dict
import logging
import time
import traceback
import tiktoken
import os
import rich
import rich_utils
from multiprocessing import Value
from config import OPENROUTER_BASE_URL, MEGALLM_BASE_URL

logger = logging.getLogger(__name__)
console = rich.get_console()

SYSTEM_MESSAGE = (
    "You are a smart contract auditor. "
    "You will be asked questions related to code properties. "
    "You can mimic answering them in the background five times and provide me "
    "with the most frequently appearing answer. Furthermore, please strictly "
    "adhere to the output format specified in the question; there is no need "
    "to explain your answer."
)

# Token encoder
encoder = tiktoken.encoding_for_model("gpt-3.5-turbo")

# ✅ Initialize OpenAI configuration (for OpenRouter)
openai.api_key = os.getenv("OPENAI_API_KEY")
openai.api_base = OPENROUTER_BASE_URL  # e.g. "https://openrouter.ai/api/v1"

# Token counters
tokens_sent = Value("d", 0)
tokens_received = Value("d", 0)
tokens_sent_gpt4 = Value("d", 0)
tokens_received_gpt4 = Value("d", 0)


class Chat:
    def __init__(self) -> None:
        self.currentSession: List[Dict[str, str]] = []

    def newSession(self) -> None:
        self.currentSession = []

    def sendMessages(self, message: str, GPT4=False) -> str:
        """Send a message using OpenRouter (OpenAI-compatible API)."""
        self.currentSession = [
            {"role": "system", "content": SYSTEM_MESSAGE},
            {"role": "user", "content": message},
        ]

        model = "openai/gpt-4" if GPT4 else "openai/gpt-4o-mini"

        while True:
            try:
                response = openai.ChatCompletion.create(
                    model=model,
                    messages=self.currentSession,
                    temperature=0,
                    top_p=1.0,
                )
                break

            except openai.error.RateLimitError:
                logger.warning("Rate limit reached. Sleeping 30s...")
                time.sleep(30)

            except openai.error.InvalidRequestError as e:
                if "context_length_exceeded" in str(e):
                    logger.error("Too long context, skipping...")
                    return "KeySentence: "
                else:
                    logger.warning(f"Invalid request: {e}")
                    time.sleep(3)

            except (openai.error.APIConnectionError, TimeoutError):
                logger.warning("Connection/Timeout error. Retrying in 5s...")
                time.sleep(5)

            except openai.error.APIError as e:
                if "502" in str(e):
                    logger.warning("502 Bad Gateway. Retrying in 5s...")
                    logger.warning(traceback.format_exc())
                    time.sleep(5)
                else:
                    raise e

        reply = response["choices"][0]["message"]["content"]

        # Token accounting
        tokens = len(encoder.encode(SYSTEM_MESSAGE)) + len(encoder.encode(message))
        reply_tokens = len(encoder.encode(reply))

        if GPT4:
            tokens_sent_gpt4.value += tokens
            tokens_received_gpt4.value += reply_tokens
        else:
            tokens_sent.value += tokens
            tokens_received.value += reply_tokens

        self.currentSession.append({"role": "assistant", "content": reply})
        console.print(rich_utils.make_response_panel(reply, "Response"))

        return reply

    def makeYesOrNoQuestion(self, question: str) -> str:
        return f"{question}. Please answer in one word: yes or no."

    def makeCodeQuestion(self, question: str, code: str):
        return f'Please analyze the following code and answer the question: "{question}"\n{code}'
