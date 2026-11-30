namespace SWAV.Core.Models;

/// <summary>An executable under analysis. <see cref="IsMalicious"/> is the ground-truth label, known only for evaluation corpora.</summary>
public sealed record Sample(string Path, bool? IsMalicious = null);
