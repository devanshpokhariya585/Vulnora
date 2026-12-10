"""
Vulnora QLoRA Fine-Tuning Script (Run on Google Colab / Kaggle T4 16GB GPU).
Base model: Qwen/Qwen2.5-Coder-3B-Instruct (Apache 2.0 License)
"""
import torch
from datasets import load_dataset
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, TrainingArguments
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from trl import SFTTrainer

MODEL_ID = "Qwen/Qwen2.5-Coder-3B-Instruct"
DATASET_PATH = "ai_training/datasets/processed/train.jsonl"
OUTPUT_DIR = "ai_training/adapters/vulnora-qwen2.5-coder-3b-lora"

def format_prompt(example):
    return (
        f"### Instruction:\n{example['instruction']}\n\n"
        f"### Solidity Code:\n```solidity\n{example['input']}\n```\n\n"
        f"### Security Analysis:\n{example['output']}"
    )

def main():
    bnb_config = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        bnb_4bit_use_double_quant=True,
    )

    tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
    tokenizer.pad_token = tokenizer.eos_token

    model = AutoModelForCausalLM.from_pretrained(
        MODEL_ID,
        quantization_config=bnb_config,
        device_map="auto",
    )
    model = prepare_model_for_kbit_training(model)

    lora_config = LoraConfig(
        r=16,
        lora_alpha=32,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
    )
    model = get_peft_model(model, lora_config)
    model.print_trainable_parameters()

    dataset = load_dataset("json", data_files=DATASET_PATH, split="train")

    training_args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        per_device_train_batch_size=2,
        gradient_accumulation_steps=4,
        num_train_epochs=3,
        learning_rate=2e-4,
        fp16=True,
        logging_steps=10,
        save_strategy="epoch",
        optim="paged_adamw_8bit",
    )

    trainer = SFTTrainer(
        model=model,
        train_dataset=dataset,
        tokenizer=tokenizer,
        formatting_func=format_prompt,
        args=training_args,
        max_seq_length=1024,
    )

    trainer.train()
    model.save_pretrained(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print(f"Saved Vulnora LoRA adapters to {OUTPUT_DIR}")

if __name__ == "__main__":
    main()
