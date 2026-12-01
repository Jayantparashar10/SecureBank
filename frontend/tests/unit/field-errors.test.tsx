import { fireEvent, render, screen } from "@testing-library/react";
import { useForm } from "react-hook-form";
import { describe, expect, it } from "vitest";

import { apiError, csrf, fakeFetch, loadClient } from "./helpers";

type Values = { customer_id: string; password: string };

// A minimal form wired the way every real form will be: submit through the
// client, then applyFieldErrors on failure.
async function renderForm() {
  const { api, unwrap, applyFieldErrors } = await loadClient();

  function Form() {
    const { register, handleSubmit, setError, formState } = useForm<Values>();
    const onSubmit = handleSubmit(async (values) => {
      try {
        await unwrap(api.POST("/auth/login", { body: values }));
      } catch (err) {
        applyFieldErrors(err, setError);
      }
    });
    const field = (name: keyof Values, label: string) => {
      const message = formState.errors[name]?.message;
      return (
        <div>
          <label htmlFor={name}>{label}</label>
          <input
            id={name}
            aria-invalid={message ? true : undefined}
            aria-describedby={message ? `${name}-error` : undefined}
            {...register(name)}
          />
          {message && <p id={`${name}-error`}>{message}</p>}
        </div>
      );
    };
    return (
      <form onSubmit={onSubmit}>
        {field("customer_id", "Customer ID")}
        {field("password", "Password")}
        <button type="submit">Sign in</button>
      </form>
    );
  }

  render(<Form />);
}

describe("422 field errors", () => {
  it("land on the matching inputs and keep what the user typed", async () => {
    fakeFetch(
      csrf("t1"),
      apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { password: "Use at least 10 characters." },
      }),
    );
    await renderForm();

    fireEvent.change(screen.getByLabelText("Customer ID"), { target: { value: "SB12345678" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "short" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));

    const password = screen.getByLabelText("Password");
    expect(await screen.findByText("Use at least 10 characters.")).toBeTruthy();
    expect(password.getAttribute("aria-invalid")).toBe("true");
    expect(password.getAttribute("aria-describedby")).toBe("password-error");
    expect((password as HTMLInputElement).value).toBe("short");

    const customerID = screen.getByLabelText("Customer ID");
    expect(customerID.getAttribute("aria-invalid")).toBeNull();
    expect((customerID as HTMLInputElement).value).toBe("SB12345678");
  });
});

// The first field the server rejected takes focus (a screen reader then
// reads its label and error), and TextField's error is a live alert.
describe("field errors for assistive tech", () => {
  it("focus the first rejected field", async () => {
    fakeFetch(
      csrf("t1"),
      apiError(422, "validation_failed", "Some fields are invalid.", {
        fields: { customer_id: "Unknown format.", password: "Use at least 10 characters." },
      }),
    );
    await renderForm();
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByText("Use at least 10 characters.");
    expect(document.activeElement).toBe(screen.getByLabelText("Customer ID"));
  });

  it("TextField announces its error", async () => {
    const { TextField } = await import("@/components/bank/TextField");
    render(<TextField label="Amount" error="Enter an amount." />);
    expect(screen.getByRole("alert").textContent).toBe("Enter an amount.");
    expect(screen.getByLabelText("Amount").getAttribute("aria-describedby")).toBe(screen.getByRole("alert").id);
  });
});
