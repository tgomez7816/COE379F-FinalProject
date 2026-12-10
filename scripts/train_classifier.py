from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

import torch
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModelForSequenceClassification, AutoTokenizer


class EmailDataset(Dataset):
    def __init__(self, path: Path, tokenizer, max_length: int):
        csv.field_size_limit(10_000_000)
        with path.open(newline="", encoding="utf-8") as f:
            self.rows = list(csv.DictReader(f))
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.rows)

    def __getitem__(self, index):
        row = self.rows[index]
        text = f"{row['subject']}\n\n{row['text']}"
        item = self.tokenizer(text, truncation=True, max_length=self.max_length,
                              padding="max_length", return_tensors="pt")
        return {key: value.squeeze(0) for key, value in item.items()}, int(row["label"])


def batches(dataset, batch_size, shuffle):
    def collate(rows):
        inputs = {key: torch.stack([row[0][key] for row in rows]) for key in rows[0][0]}
        return inputs, torch.tensor([row[1] for row in rows], dtype=torch.long)
    return DataLoader(dataset, batch_size=batch_size, shuffle=shuffle, collate_fn=collate)


def scores(model, loader, device):
    model.eval()
    probs, labels = [], []
    with torch.no_grad():
        for inputs, target in loader:
            inputs = {key: value.to(device) for key, value in inputs.items()}
            probs.extend(model(**inputs).logits.softmax(dim=-1)[:, 1].cpu().tolist())
            labels.extend(target.tolist())
    return probs, labels


def metrics(probs, labels, threshold):
    pred = [p >= threshold for p in probs]
    tp = sum(p and y == 1 for p, y in zip(pred, labels))
    fp = sum(p and y == 0 for p, y in zip(pred, labels))
    fn = sum(not p and y == 1 for p, y in zip(pred, labels))
    tn = sum(not p and y == 0 for p, y in zip(pred, labels))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": threshold, "precision": precision, "recall": recall,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            "accuracy": (tp + tn) / len(labels) if labels else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=Path("data/splits"))
    parser.add_argument("--out", type=Path, default=Path("models/distilbert-phishing"))
    parser.add_argument("--base-model", default="distilbert-base-uncased")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--seed", type=int, default=379)
    args = parser.parse_args()

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    train = EmailDataset(args.data / "train.csv", tokenizer, args.max_length)
    val = EmailDataset(args.data / "val.csv", tokenizer, args.max_length)
    train_loader = batches(train, args.batch_size, True)
    val_loader = batches(val, args.batch_size, False)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.base_model, num_labels=2, id2label={0: "legitimate", 1: "phishing"},
        label2id={"legitimate": 0, "phishing": 1})
    model.to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.learning_rate)

    best_f1 = -1.0
    best_threshold = 0.5
    for epoch in range(args.epochs):
        model.train()
        for inputs, labels in train_loader:
            inputs = {key: value.to(device) for key, value in inputs.items()}
            labels = labels.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = model(**inputs, labels=labels).loss
            loss.backward()
            optimizer.step()
        probabilities, labels = scores(model, val_loader, device)
        epoch_metrics = max((metrics(probabilities, labels, t)
                             for t in [i / 100 for i in range(10, 91, 5)]),
                            key=lambda row: row["f1"])
        print(f"epoch {epoch + 1}: {json.dumps(epoch_metrics)}")
        if epoch_metrics["f1"] > best_f1:
            best_f1 = epoch_metrics["f1"]
            best_threshold = epoch_metrics["threshold"]
            args.out.mkdir(parents=True, exist_ok=True)
            model.save_pretrained(args.out)
            tokenizer.save_pretrained(args.out)
            (args.out / "threshold.json").write_text(json.dumps({
                "threshold": best_threshold, "validation": epoch_metrics
            }, indent=2) + "\n")

    test_path = args.data / "test.csv"
    if test_path.exists():
        model = AutoModelForSequenceClassification.from_pretrained(args.out).to(device)
        test = EmailDataset(test_path, tokenizer, args.max_length)
        test_probs, test_labels = scores(model, batches(test, args.batch_size, False), device)
        report = {"model": args.base_model, "device": str(device), "n_test": len(test),
                  **metrics(test_probs, test_labels, best_threshold)}
        (args.out / "test_metrics.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
