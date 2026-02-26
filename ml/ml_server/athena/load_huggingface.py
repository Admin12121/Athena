import os
import sys
from huggingface_hub import HfApi, create_repo
from transformers import AutoModelForSequenceClassification, AutoTokenizer

SAVE_DIR = "saved_model"
HF_USERNAME = "Solegon"
REPO_NAME = f"{HF_USERNAME}/prompt-safety-bert"

# ── Check model exists ──
if not os.path.exists(SAVE_DIR):
    print(f"❌ Folder '{SAVE_DIR}/' not found!")
    sys.exit(1)

files = os.listdir(SAVE_DIR)
model_found = any("model" in f or "safetensors" in f for f in files)
if not model_found:
    print(f"❌ No model weights found in '{SAVE_DIR}'!")
    sys.exit(1)
print(f"✅ Model files found in {SAVE_DIR}.")

# ── Check login ──
api = HfApi()
try:
    user = api.whoami()
    username = user.get("name", "unknown")
    print(f"✅ Logged in as: {username}")
    if username.lower() != HF_USERNAME.lower():
        REPO_NAME = f"{username}/prompt-safety-bert"
        print(f"⚠️ Updating repo to: {REPO_NAME}")
except Exception:
    print("❌ Not logged in. Run `huggingface-cli login` first.")
    sys.exit(1)

# ── Create repo ──
try:
    create_repo(repo_id=REPO_NAME, repo_type="model", private=False, exist_ok=True)
    print(f"✅ Repo ready: {REPO_NAME}")
except Exception as e:
    print(f"⚠️ Repo creation warning: {e}")

# ── Upload model & tokenizer ──
try:
    model = AutoModelForSequenceClassification.from_pretrained(SAVE_DIR)
    model.push_to_hub(REPO_NAME)
    print("✅ Model uploaded.")
except Exception as e:
    print(f"❌ Model upload failed: {e}")
    sys.exit(1)

try:
    tokenizer = AutoTokenizer.from_pretrained(SAVE_DIR)
    tokenizer.push_to_hub(REPO_NAME)
    print("✅ Tokenizer uploaded.")
except Exception as e:
    print(f"❌ Tokenizer upload failed: {e}")

# ── Upload extra files ──
for extra in ["label_mapping.json", "config_used.json"]:
    path = os.path.join(SAVE_DIR, extra)
    if os.path.exists(path):
        try:
            api.upload_file(path_or_fileobj=path, path_in_repo=extra, repo_id=REPO_NAME)
            print(f"✅ Uploaded {extra}")
        except Exception as e:
            print(f"⚠️ {extra} upload failed: {e}")

# ── Upload README model card ──
readme_content = f"""---
language:
  - en
license: mit
library_name: transformers
tags:
  - text-classification
  - safety
  - jailbreak-detection
  - prompt-injection
  - content-moderation
  - distilbert
datasets:
  - SalKhan12/prompt-safety-dataset
  - TrustAIRLab/in-the-wild-jailbreak-prompts
  - allenai/wildguardmix
  - allenai/wildjailbreak
pipeline_tag: text-classification
model-index:
  - name: prompt-safety-bert
    results:
      - task:
          type: text-classification
          name: Prompt Safety Classification
        metrics:
          - type: f1
            value: 0.96
            name: F1
---

# 🛡️ Prompt Safety BERT

A fine-tuned DistilBERT model for **safe/unsafe prompt classification**.
"""

try:
    api.upload_file(
        path_or_fileobj=readme_content.encode("utf-8"),
        path_in_repo="README.md",
        repo_id=REPO_NAME
    )
    print("✅ README uploaded.")
except Exception as e:
    print(f"❌ README upload failed: {e}")