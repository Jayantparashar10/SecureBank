"use client";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { SettingsNav } from "@/components/settings/SettingsNav";
import { ChangeEmail, ChangePassword, ChangePin, FreezeAccount, NewRecoveryCodes } from "@/components/settings/security";
import { formatDateTime } from "@/lib/format";
import { useSession } from "@/lib/session/session";
import { useProfile } from "@/lib/settings/queries";

// Customers get every section; staff only the password and recovery codes
// (the API refuses the rest with 403).
export default function SecuritySettingsPage() {
  const { data: me } = useSession();
  const profile = useProfile();
  const customer = me?.user.role === "customer";
  const p = profile.data;

  return (
    <div className="mx-auto grid w-full max-w-2xl gap-6">
      <h1 className="text-2xl font-semibold">Settings</h1>
      <SettingsNav />
      {profile.isError ? (
        <ErrorNotice error={profile.error} onRetry={() => void profile.refetch()} />
      ) : (
        p && (
          <dl className="grid gap-x-8 gap-y-2 rounded-lg border p-4 text-sm sm:grid-cols-2">
            <Item label="Name">{p.full_name}</Item>
            <Item label="Customer ID">
              <span className="font-mono">{p.customer_id}</span>
            </Item>
            <Item label="Email">{p.email_masked}</Item>
            <Item label="Mobile">{p.mobile_masked}</Item>
            <Item label="Member since">{formatDateTime(p.created_at)}</Item>
          </dl>
        )
      )}
      <ChangePassword />
      {customer && <ChangePin />}
      {customer && <ChangeEmail />}
      <NewRecoveryCodes />
      {customer && <FreezeAccount />}
    </div>
  );
}

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
