'use client'

import { useState, type FormEvent } from 'react'
import { IconAlertTriangle, IconArrowRight } from '@tabler/icons-react'
import { Button } from '@/components/ui/button'
import { INPUT_CLS, LABEL_CLS } from '@/lib/ui-classes'
import { cn } from '@/lib/utils'
import { panel, warning, type CutoverBranch, type CutoverStep, type Detail } from './model'

type Mode = 'rollback' | 'rollout'
const modes: Record<Mode, { label: string; text: string }> = {
  rollback: {
    label: 'Rollback to router',
    text: 'Turns the user VLANs and other VLANs with clients on at the router, then shuts the SD-WAN trunk. The configuration is not saved, so a reload returns to the previous state.',
  },
  rollout: {
    label: 'Rollout to SD-WAN',
    text: 'Turns the SD-WAN trunk on, waits for its link, then shuts the user VLANs and any VLAN the last rollback turned on. The configuration is saved on each changed device.',
  },
}

function Steps({ steps }: { steps: CutoverStep[] }) {
  return (
    <ol className="space-y-1 text-xs">
      {steps.map((step, index) => (
        <li key={index} className="flex flex-wrap items-center gap-x-2">
          <span className="w-4 text-right text-muted-foreground tabular-nums">{index + 1}</span>
          <span>
            {step.device} <span className="text-muted-foreground">({step.ip})</span>
          </span>
          <IconArrowRight size={12} aria-hidden />
          <code>
            {step.name}: {step.command}
          </code>
          {step.reason && <span className="text-muted-foreground">{step.reason}</span>}
          {step.status && (
            <span
              className={step.status === 'Done' ? 'text-[var(--success-text)]' : 'text-destructive'}
            >
              {step.status}
            </span>
          )}
        </li>
      ))}
    </ol>
  )
}

function Branch({
  branch,
  mode,
  checked,
  toggle,
}: {
  branch: CutoverBranch
  mode?: Mode
  checked?: boolean
  toggle?: () => void
}) {
  const steps = branch.steps ?? (mode ? branch.plans[mode] : [])
  const selectable = !!mode && branch.ready && steps.length > 0
  return (
    <li className="space-y-3 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <label className="mr-auto flex items-center gap-2 text-sm font-medium">
          {mode && (
            <input type="checkbox" checked={checked} disabled={!selectable} onChange={toggle} />
          )}
          {branch.site}
        </label>
        <span className="text-xs text-muted-foreground">
          {branch.outcome ? 'Before' : 'Now on'} · {branch.position}
        </span>
        {!branch.outcome && (
          <span
            className={cn(
              'rounded-md border px-1.5 py-0.5 text-[11px] font-medium',
              branch.ready
                ? 'border-transparent bg-success-bg text-[var(--success-text)]'
                : 'border-warning-border bg-warning-bg text-[var(--warning-text)]',
            )}
          >
            {branch.ready ? 'Ready' : 'Blocked'}
          </span>
        )}
      </div>
      {branch.outcome && <p className="text-sm">{branch.outcome}.</p>}
      {branch.blocked.map((reason) => (
        <p key={reason} className="text-xs text-destructive">
          {reason}
        </p>
      ))}
      {steps.length > 0 ? (
        <Steps steps={steps} />
      ) : (
        branch.ready && mode && <p className="text-xs">Already in this position.</p>
      )}
      {branch.notes.length > 0 && (
        <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer">Notes · {branch.notes.length}</summary>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {branch.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </details>
      )}
    </li>
  )
}

export function Cutover({
  run,
  latest,
  enabled,
  busy,
  execute,
}: {
  run: Detail
  latest: boolean
  enabled: boolean
  busy: boolean
  execute: (body: unknown) => Promise<void>
}) {
  const [mode, setMode] = useState<Mode>('rollback')
  const [chosen, choose] = useState<string[]>([])
  const [reviewed, review] = useState(false)
  const [confirmation, confirm] = useState('')
  const [error, fail] = useState('')
  const [filter, search] = useState('')
  const branches = run.branches ?? []
  const check = run.mode === 'check'
  const usable = check && latest && enabled
  const phrase = `${mode.toUpperCase()} ${chosen.length}`
  function reset() {
    review(false)
    confirm('')
    fail('')
  }
  async function submit(event: FormEvent) {
    event.preventDefault()
    fail('')
    try {
      await execute({
        action: 'execute',
        check: run.id,
        mode,
        reviewed,
        confirmation,
        sites: Object.fromEntries(
          branches.filter((b) => chosen.includes(b.site)).map((b) => [b.site, b.digest]),
        ),
      })
    } catch (e) {
      reset()
      fail((e as Error).message)
    }
  }
  const shown = branches.filter((b) =>
    [b.site, ...b.devices.flatMap((d) => [d.hostname, d.ip])]
      .join('\n')
      .toLowerCase()
      .includes(filter.toLowerCase()),
  )
  return (
    <form onSubmit={submit} className={panel}>
      <div className="space-y-4 p-5">
        <h2 className="text-sm font-semibold">
          {check ? 'Checked branches' : `${run.mode === 'rollout' ? 'Rollout' : 'Rollback'} result`}
          {run.requestedBy && (
            <span className="font-normal text-muted-foreground"> · by {run.requestedBy}</span>
          )}
        </h2>
        {check && !enabled && (
          <p className={warning}>
            Checks work, but changes are off on this server. An operator can set
            AUTOMATION_CUTOVER=enabled on the worker to allow them.
          </p>
        )}
        {check && enabled && !latest && (
          <p className="text-sm text-muted-foreground">
            Only the latest check can be used for a change. Run a new check.
          </p>
        )}
        {usable && (
          <fieldset className="grid gap-3 sm:grid-cols-2">
            <legend className="sr-only">Direction</legend>
            {(Object.entries(modes) as [Mode, (typeof modes)[Mode]][]).map(([key, item]) => (
              <label
                key={key}
                className={cn(
                  'cursor-pointer space-y-1 rounded-lg border p-4 text-sm',
                  mode === key && 'border-primary ring-1 ring-primary',
                )}
              >
                <span className="flex items-center gap-2 font-medium">
                  <input
                    type="radio"
                    name="mode"
                    checked={mode === key}
                    onChange={() => {
                      setMode(key)
                      choose([])
                      reset()
                    }}
                  />
                  {item.label}
                </span>
                <span className="block text-xs text-muted-foreground">{item.text}</span>
              </label>
            ))}
          </fieldset>
        )}
        {branches.length > 5 && (
          <input
            className={INPUT_CLS}
            aria-label="Search branches"
            placeholder="Search a branch, hostname or IP"
            value={filter}
            onChange={(e) => search(e.target.value)}
          />
        )}
      </div>
      <ul className="max-h-[60vh] divide-y overflow-y-auto border-t">
        {shown.map((branch) => (
          <Branch
            key={branch.site}
            branch={branch}
            mode={usable ? mode : undefined}
            checked={chosen.includes(branch.site)}
            toggle={() => {
              choose((old) =>
                old.includes(branch.site)
                  ? old.filter((site) => site !== branch.site)
                  : [...old, branch.site],
              )
              reset()
            }}
          />
        ))}
      </ul>
      {error && (
        <p role="alert" className="border-t p-5 text-sm text-destructive">
          {error}
        </p>
      )}
      {usable && chosen.length > 0 && (
        <div className="space-y-4 border-t p-5">
          <p className={cn(warning, 'flex gap-2')}>
            <IconAlertTriangle size={18} className="shrink-0" aria-hidden />
            <span>
              This changes production devices and briefly interrupts users at {chosen.join(', ')}.
              Every device is read again first. A branch that no longer matches this check is left
              unchanged.
            </span>
          </p>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={reviewed} onChange={(e) => review(e.target.checked)} />I
            reviewed every step for the selected branches.
          </label>
          <div className="flex flex-wrap items-end gap-3">
            <label className="w-full sm:w-64">
              <span className={LABEL_CLS}>
                Type <code>{phrase}</code> to confirm
              </span>
              <input
                className={INPUT_CLS}
                autoComplete="off"
                spellCheck={false}
                value={confirmation}
                onChange={(e) => confirm(e.target.value)}
              />
            </label>
            <Button variant="destructive" disabled={busy || !reviewed || confirmation !== phrase}>
              Start {mode} · {chosen.length}
            </Button>
          </div>
        </div>
      )}
    </form>
  )
}
