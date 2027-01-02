// Where a key of a service belongs. One that went to another host is worth a look; a host of its own service mostly is the
// key doing its work. Only for services whose hosts are few and well known: a wrong "not a GitHub host" is worse than none.
const SERVICES: { rule: RegExp; name: string; hosts: string[] }[] = [
  { rule: /^github-/, name: "GitHub", hosts: ["github.com", "githubusercontent.com", "githubcopilot.com", "ghcr.io"] },
  { rule: /^npm-/, name: "npm", hosts: ["npmjs.org", "npmjs.com"] },
  { rule: /^aws-/, name: "AWS", hosts: ["amazonaws.com", "aws.amazon.com", "amazonaws.com.cn", "api.aws"] },
  { rule: /^stripe-/, name: "Stripe", hosts: ["stripe.com"] },
  { rule: /^openai-/, name: "OpenAI", hosts: ["openai.com"] },
  { rule: /^anthropic-/, name: "Anthropic", hosts: ["anthropic.com"] },
  { rule: /^slack-/, name: "Slack", hosts: ["slack.com"] },
  { rule: /^pypi-/, name: "PyPI", hosts: ["pypi.org"] },
  { rule: /^huggingface-/, name: "Hugging Face", hosts: ["huggingface.co", "hf.co"] },
];

/** The service whose key this is, when the host is not one of its own. */
export function strangeTo(rule: string, site: string): string | undefined {
  const service = SERVICES.find((s) => s.rule.test(rule));
  // An address without a name says nothing of whose it is.
  const host = site.replace(/:\d+$/, "").toLowerCase();
  if (!service || !/[a-z]/.test(host) || host.includes(":")) return undefined;
  return service.hosts.some((h) => host === h || host.endsWith(`.${h}`)) ? undefined : service.name;
}
