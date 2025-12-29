import logging
import datetime

OPENAI_API_KEY = "NOT NEEDED"

OPENAI_APIS = ["NOT NEEDED"]

GPT4_API = "NOT NEEDED"


GITHUB_TOKEN = "NOT NEEDED"
LOGGING_LEVEL = logging.INFO
LOGGING_FORMAT = "%(name)s: %(message)s"
# LOGGING_TARGET = datetime.datetime.now().strftime("logs/main.py-output-%Y%m%d-%H%M%S.log")
STATEMENT_FILE = "output/statements.csv"
WRITE_STATEMENTS_INTO_FILE = True
BACKUP_STATEMENTS = True

ENABLE_STATIC_ANALYSIS = True

SEND_PRICE = 0.0015 / 1000
RECEIVE_PRICE = 0.002 / 1000

GPT4_SEND_PRICE = 0.03 / 1000
GPT4_RECEIVE_PRICE = 0.06 / 1000

OPENROUTER_API_KEY = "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"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

MEGALLM_BASE_URL = "https://ai.megallm.io/v1"