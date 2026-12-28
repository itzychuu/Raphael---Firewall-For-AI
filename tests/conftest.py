"""Pytest configuration isolating offline tests from user's local .env real-tool settings."""
import os

os.environ["RAPHAEL_TOOL_MODE"] = "mock"
os.environ["RAPHAEL_ENABLE_REAL_FILES"] = "false"
os.environ["RAPHAEL_ENABLE_REAL_TASKS"] = "false"
os.environ["RAPHAEL_ENABLE_REAL_EMAIL"] = "false"
os.environ["RAPHAEL_ENABLE_REAL_BROWSER"] = "false"
os.environ["RAPHAEL_ENABLE_REAL_SOCIAL"] = "false"
os.environ["RAPHAEL_ENABLE_REAL_SHELL"] = "false"
os.environ["RAPHAEL_QUARANTINE_READER"] = "false"
