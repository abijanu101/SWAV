namespace SWAV.Core.Models;

/// <summary>The binary classification reported by a single detector.</summary>
public sealed record DetectorVerdict(string Detector, bool IsMalicious);
