"use client";

import * as React from "react";
import { cn } from "cn";
import { OTPInput, OTPInputContext } from "input-otp";
import { MinusIcon } from "lucide-react";

// A code copied from an email or an app often comes as "482 913" or "482-913": paste it without the gaps.
const withoutSpacing = (pasted: string) => pasted.replace(/[\s-]/g, "");

function InputOTP({
  className,
  containerClassName,
  pasteTransformer = withoutSpacing,
  ...props
}: React.ComponentProps<typeof OTPInput> & {
  containerClassName?: string;
}) {
  return (
    <OTPInput
      data-slot="input-otp"
      containerClassName={cn("flex items-center has-disabled:opacity-50", containerClassName)}
      spellCheck={false}
      pasteTransformer={pasteTransformer}
      className={cn("disabled:cursor-not-allowed", className)}
      {...props}
    />
  );
}

function InputOTPGroup({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="input-otp-group" className={cn("flex items-center", className)} {...props} />;
}

function InputOTPSlot({
  index,
  className,
  ...props
}: React.ComponentProps<"div"> & {
  index: number;
}) {
  const inputOTPContext = React.useContext(OTPInputContext);
  const { char, hasFakeCaret, isActive } = inputOTPContext?.slots[index] ?? {};

  return (
    <div
      data-slot="input-otp-slot"
      data-active={isActive}
      data-filled={char ? true : undefined}
      className={cn("relative flex items-center justify-center data-[active=true]:z-10", className)}
      {...props}
    >
      {char}
      {hasFakeCaret && (
        <div
          data-slot="input-otp-caret"
          className="pointer-events-none absolute inset-0 flex items-center justify-center"
        >
          <div data-slot="input-otp-caret-line" />
        </div>
      )}
    </div>
  );
}

function InputOTPSeparator({ ...props }: React.ComponentProps<"div">) {
  return (
    <div data-slot="input-otp-separator" className="flex items-center" role="separator" {...props}>
      <MinusIcon />
    </div>
  );
}

export { InputOTP, InputOTPGroup, InputOTPSlot, InputOTPSeparator };
