# PR Split Plan for `workload-condition-overwrites`

## PR 1: Cleanup / Refactoring (no behavior change) — MERGED

https://github.com/openshift/library-go/pull/2197

- Replace inline error message loops with `errors.Join`
- Use `ptr.Deref` for replicas
- Fix `areCondidtionsEqual` typo
- Remove unnecessary `Template`/`Labels` from test fixtures

---

## PR 2: Rework of the progressing condition — MERGED

https://github.com/openshift/library-go/pull/2203

Based on PR 1.

### New function in `pkg/apps/deployment/`
- `DeploymentProgressingCondition(deployment *appsv1.Deployment) → operatorv1.OperatorCondition`
  - Computes the Progressing condition from deployment status and replica counts
  - Uses exported helpers: `HasDeploymentProgressed`, `HasDeploymentTimedOutProgressing`

### Source changes in `pkg/operator/apiserver/controller/workload/`
- Call the new helper instead of computing the progressing condition inline
- Remove `workloadAtHighestGeneration` as a signal for `Progressing`
- Replace `v1helpers.IsUpdatingTooLong()` with deployment-native `ProgressDeadlineExceeded`
- Add `ProgressDeadlineExceeded` as a new Progressing=False reason
- Change wording "latest generation" → "latest revision" in PodsUpdating message

### Test scenarios added/updated
- "unavailable workload with progress deadline exceeded" (was "updated for too long")
- "unavailable workload progressing normally" (was "updated for a short time")
- "all pods updated but not all available yet"
- "available workload with progress deadline exceeded"
- "workload rollout with maxSurge"

---

## PR 3: Rework of the degraded condition

Based on master (PR 2 merged). Branch: `pr3-degraded` (single commit, cherry-picked from the old local `pr3-degraded-rework` 008cc9f0f).

### New helpers in `pkg/apps/deployment/degraded.go`
- `DeploymentDegradedCondition(deployment *appsv1.Deployment, podsLister, now) → (operatorv1.OperatorCondition, error)`
  - `ProgressDeadlineExceeded` → `True/ProgressDeadlineExceeded`
  - Progressed + unavailable + (zero available OR failing pods) → `True/UnavailablePod` (zero available is reported immediately so a full outage is never masked)
  - Otherwise → `False/AsExpected`
- `HasFailingPods(deployment, podsLister, now) (bool, error)` (exported): lists pods by `Spec.Selector`, skips terminating pods and pods in a terminal phase (Succeeded/Failed), applies `ProgressDeadlineSeconds` deadline and MinReadySeconds-based flapping detection
- `findPodReadyCondition` (unexported)
- `status.go`: `PodContainersStatus` split into unexported `podContainersStatus(pods, selector)` so pods are listed once (no public API change)

Note: `progressing.go` from PR 2 is retained — not rolled back. `pkg/apps/deployment` becomes a coherent library of deployment→operator-condition mappings.

### Source changes in `pkg/operator/apiserver/controller/workload/workload.go`
- Call `DeploymentDegradedCondition` instead of inline switch
- Add `defer` for SyncError so errors appended during degraded computation surface on `WorkloadDegraded`
- When `workload == nil`, also set `WorkloadDegraded=True/NoDeployment`
- `ProgressDeadlineExceeded` now also reports `DeploymentDegraded=True`
- Degraded only when pods are actually failing past `ProgressDeadlineSeconds`, not during normal rollouts
- Remove trailing period from "no pods available on any node" message
- Add `errMessage` helper; add `"time"` import; remove `"strings"` import

### Test infrastructure (carried with this PR)
- Add `podListErr` field to scenario struct and wire through `fakePodLister`
- Add `previousConditions` field to seed prior operator status
- Unit tests for helpers in `pkg/apps/deployment/degraded_test.go`

### Test scenarios added/updated
- "unavailable workload that previously progressed successfully" (replaces old "incomplete workload")
- "partially available workload with failing pod" (replaces old "zero available after successful rollout")
- "zero available replicas, no pods exist"
- "pod list error"
- "terminating pod past deadline is not reported as failing"
- "pod with flapping Ready condition after successful rollout detected as failing"
- "pod with flapping Ready condition after successful rollout within combined deadline not flagged"
- "stably ready pod after successful rollout past combined deadline not flagged as flapping"
- "workload recovering from progress deadline exceeded"
- "workload scaling with generation mismatch"
- "partially available during scale-up, pods starting"
- "partially available during scale-up, new pods failing"
- "partially available during active rollout, pods starting"

---

## PR 4: Changes related to version recording

Based on PR 2.

### Source changes
- Inline the version-recording guard: replace `workloadAtHighestGeneration && workloadHasAllPodsAvailable && workloadHasAllPodsUpdated` intermediate variables with direct field comparisons at the recording site
- This is required because `workloadAtHighestGeneration` was removed from progressing logic in PR 2, but the generation check is still needed here

### Test infrastructure (carried with this PR)
- Wire `versionRecorder` (`status.NewVersionGetter()`) and `targetOperandVersion` into test controller setup

### Test scenarios added
- "version recorded when at highest revision"
- "version not recorded when not at highest revision"
- "version not recorded when generation != observed generation"
- "version not recorded when available replicas < desired"
- "version not recorded when updated replicas < desired"

---

## Dependency order

```
PR 1 (cleanup, MERGED) → PR 2 (progressing, MERGED) → PR 3 (degraded)
                                             → PR 4 (version)
```

PRs 1 and 2 are merged. PRs 3 and 4 both build on PR 2 and are independent of each other. `podListErr` test infra is carried with PR 3 (first needed there); `versionRecorder` and `targetOperandVersion` are carried with PR 4.
