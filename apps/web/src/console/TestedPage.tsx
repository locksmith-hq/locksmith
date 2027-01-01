import { Button } from "@locksmith-hq/ui/button";
import { CardPage } from "./EmailCode";

/** What the window of a test sign-in shows once it is back: the page that started it has the details. */
export function TestedPage({ worked, close = () => window.close() }: { worked: boolean; close?: () => void }) {
  return (
    <CardPage
      title={worked ? "The test sign-in worked" : "The test sign-in failed"}
      lede={
        worked
          ? "Go back to the single sign-on page to see what came back. This window can be closed."
          : "Go back to the single sign-on page to see why. This window can be closed."
      }
    >
      <Button size="lg" className="w-full" type="button" onClick={close}>
        Close this window
      </Button>
    </CardPage>
  );
}
