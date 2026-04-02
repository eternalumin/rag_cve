# Evaluation Results Directory

Results from evaluation runs are saved here.

## Metrics

| Metric | Description | Target |
|--------|-------------|--------|
| Accuracy | % of expected CVEs in top-5 results | >90% |
| Context Precision | Relevant docs in top results | >85% |
| RAGAS | Retrieval-augmented generation score | >0.85 |

## Running Evaluation

```bash
python evaluation/evaluate.py
```
