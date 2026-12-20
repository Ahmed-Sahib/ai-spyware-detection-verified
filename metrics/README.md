# Win64 evaluation assets

- `ember2024-win64-results.png` is a visual summary of test malware recall, evasive challenge recall, and test specificity at the exported threshold.
- `ember2024-win64-results.svg` is the editable vector source for the chart.
- `../training-results/evaluation.json` contains the complete metrics and run metadata extracted from the Colab export.
- `../training-results/Win64-training.zip` is the original model and evaluation export.

The challenge partition contains malware only. Its 31.58% recall must be read separately from the 97.61% recall on the ordinary test partition.
