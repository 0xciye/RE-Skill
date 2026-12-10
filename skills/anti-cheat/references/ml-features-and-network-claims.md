# Replay ML Aimbot Features & Shared-Network Claim Decomposition

Companion reference for [anti-cheat](../SKILL.md).

## Replay Trajectory Features
Always declare coordinate space, units, sampling rate, visibility definition (world vs replicated vs replay vs displayed), and denominator before computing rates; reconstruct only sampled segments and label gaps/interpolation.

- **Per-engagement (`f1`–`f15`):** `reaction_time_ms`, `time_to_lock_ms`, `initial_angular_distance_deg`, `trajectory_curvature_mean`, `trajectory_curvature_std`, `overshoot_magnitude`, `correction_count`, `final_hold_time_ms`, `angular_velocity_max_deg_per_sec`, `angular_velocity_std`, `micro_correction_rate` (calibrated threshold, never a universal pixel cutoff), `trajectory_straightness_ratio` (`distance / path_length`), `dx_dy_correlation`, `delta_magnitude_entropy`, `fire_timing_relative_to_lock_ms`.
- **Per-session (`s1`–`s8`):** `headshot_ratio`, `hit_ratio`, `reaction_time_cv`, `engagement_rate` (`engaged / visible`), `k/d_ratio`, `fov_engagement_boundary_sharpness`, `target_selection_optimality_score`, `trajectory_curvature_consistency`.

## Shared-Network & Restriction Claim Decomposition
Keep connection/auth failure, rate limit (HTTP `429` + `Retry-After`, RFC 6585 §4), explicit account sanction, explicit device restriction, and multi-device correlated outage separate:
- Account != physical operator; device properties differ by client-reported vs locally verified vs server-associated.
- Public IPv4 is shared via NAT/CGNAT (address-wide penalties harm unrelated users, RFC 6269 §13.1; endpoint attribution needs IP + port + proto + accurate UTC timestamp + provider records, RFC 6888 §4 / RFC 6302 §2); IPv6 temporary addresses rotate IIDs while prefixes may correlate (RFC 8981 §8).
- Decompose broad reports (e.g., "one device triggered an automatic 24-hour network ban") into five independent claims requiring separate proof: (1) restriction vs access failure, (2) address/prefix keying, (3) all devices/accounts affected, (4) exact duration + start + reset rule (failure at A and success at B bounds recovery between A and B only if continuous with no other fault), (5) staged rollout vs permanent policy. Deliver four fields: **documented policy**, **observed outcome**, **candidate explanations**, and **unknown mechanism/scope**.
