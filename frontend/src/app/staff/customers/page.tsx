"use client";

import { useState } from "react";
import { useForm } from "react-hook-form";

import { ErrorNotice } from "@/components/bank/ErrorNotice";
import { TextField } from "@/components/bank/TextField";
import { CustomerCard } from "@/components/staff/CustomerCard";
import { Button } from "@/components/ui/button";
import { ApiError } from "@/lib/api/errors";
import { useCustomer } from "@/lib/staff/queries";
import { customerIdField } from "@/lib/validation/rules";

// Lookup by exact customer ID only (no search), and every lookup is audited.
export default function CustomerLookupPage() {
  const [lookupId, setLookupId] = useState<string | null>(null);
  const customer = useCustomer(lookupId);
  const form = useForm({ defaultValues: { customer_id: "" } });
  const { errors } = form.formState;

  return (
    <div className="mx-auto grid w-full max-w-2xl gap-6">
      <h1 className="text-2xl font-semibold">Customer lookup</h1>
      <form onSubmit={(e) => void form.handleSubmit(({ customer_id }) => setLookupId(customer_id))(e)} noValidate className="flex flex-wrap items-end gap-3">
        <div className="min-w-48 flex-1">
          <TextField label="Customer ID" autoComplete="off" spellCheck={false} placeholder="SB12345678" error={errors.customer_id?.message}
            {...form.register("customer_id", {
              setValueAs: (v: string) => v.trim().toUpperCase(),
              validate: (v) => customerIdField.safeParse(v).success || "A customer ID is SB followed by 8 digits.",
            })} />
        </div>
        <Button type="submit">Look up</Button>
      </form>
      <p className="text-xs text-muted-foreground">Each lookup is recorded in the audit log.</p>
      {customer.error instanceof ApiError && customer.error.status === 404 ? (
        <p role="status" className="text-sm">No customer has that ID.</p>
      ) : customer.isError ? (
        <ErrorNotice error={customer.error} />
      ) : (
        customer.data && <CustomerCard data={customer.data} />
      )}
    </div>
  );
}
