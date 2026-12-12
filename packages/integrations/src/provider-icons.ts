// Brand marks for the secrets-sync providers (crates/ls-providers/src/registry.rs), keyed by provider id.
// Source: Simple Icons 16.40.0 (https://github.com/simple-icons/simple-icons, npm `simple-icons`), CC0-1.0; each
// entry notes the brand's own source page and its official colour. The marks and names are trademarks of their
// owners, shown only to name the product that Locksmith syncs secrets to; no endorsement is implied.
// `mono` marks use currentColor (the brand's colour is black or near-black), so the page tints them to the text
// colour in light and dark themes. The other marks keep the brand's official colour.
import type { Icon } from "./icons";

export const PROVIDER_ICONS: Record<string, Icon> = {
  // Bitbucket, #0052CC. Source: https://atlassian.design/resources/logo-library
  bitbucket: {
    mono: false,
    svg: '<svg fill="#0052CC" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M.778 1.213a.768.768 0 00-.768.892l3.263 19.81c.084.5.515.868 1.022.873H19.95a.772.772 0 00.77-.646l3.27-20.03a.768.768 0 00-.768-.891zM14.52 15.53H9.522L8.17 8.466h7.561z"></path></svg>',
  },
  // CircleCI. Source: https://circleci.com/press
  circleci: {
    mono: true,
    svg: '<svg fill="currentColor" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M8.963 12c0-1.584 1.284-2.855 2.855-2.855 1.572 0 2.856 1.284 2.856 2.855 0 1.572-1.284 2.856-2.856 2.856-1.57 0-2.855-1.284-2.855-2.856zm2.855-12C6.215 0 1.522 3.84.19 9.025c-.01.036-.01.07-.01.12 0 .313.252.576.575.576H5.59c.23 0 .433-.13.517-.333.997-2.16 3.18-3.672 5.712-3.672 3.466 0 6.286 2.82 6.286 6.287 0 3.47-2.82 6.29-6.29 6.29-2.53 0-4.714-1.5-5.71-3.673-.097-.19-.29-.336-.517-.336H.755c-.312 0-.575.253-.575.576 0 .037.014.072.014.12C1.514 20.16 6.214 24 11.818 24c6.624 0 12-5.375 12-12 0-6.623-5.376-12-12-12z"></path></svg>',
  },
  // Cloudflare Workers, #F38020. Source: https://www.cloudflare.com/developer-platform/products/
  "cloudflare-workers": {
    mono: false,
    svg: '<svg fill="#F38020" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="m8.213.063 8.879 12.136-8.67 11.739h2.476l8.665-11.735-8.89-12.14Zm4.728 0 9.02 11.992-9.018 11.883h2.496L24 12.656v-1.199L15.434.063ZM7.178 2.02.01 11.398l-.01 1.2 7.203 9.644 1.238-1.676-6.396-8.556 6.361-8.313Z"></path></svg>',
  },
  // Databricks, #FF3621. Source: https://www.databricks.com
  databricks: {
    mono: false,
    svg: '<svg fill="#FF3621" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M.95 14.184L12 20.403l9.919-5.55v2.21L12 22.662l-10.484-5.96-.565.308v.77L12 24l11.05-6.218v-4.317l-.515-.309L12 19.118l-9.867-5.653v-2.21L12 16.805l11.05-6.218V6.32l-.515-.308L12 11.974 2.647 6.681 12 1.388l7.76 4.368.668-.411v-.566L12 0 .95 6.27v.72L12 13.207l9.919-5.55v2.26L12 15.52 1.516 9.56l-.565.308Z"></path></svg>',
  },
  // GitLab, #FC6D26. Source: https://about.gitlab.com/press/press-kit/
  gitlab: {
    mono: false,
    svg: '<svg fill="#FC6D26" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="m23.6004 9.5927-.0337-.0862L20.3.9814a.851.851 0 0 0-.3362-.405.8748.8748 0 0 0-.9997.0539.8748.8748 0 0 0-.29.4399l-2.2055 6.748H7.5375l-2.2057-6.748a.8573.8573 0 0 0-.29-.4412.8748.8748 0 0 0-.9997-.0537.8585.8585 0 0 0-.3362.4049L.4332 9.5015l-.0325.0862a6.0657 6.0657 0 0 0 2.0119 7.0105l.0113.0087.03.0213 4.976 3.7264 2.462 1.8633 1.4995 1.1321a1.0085 1.0085 0 0 0 1.2197 0l1.4995-1.1321 2.4619-1.8633 5.006-3.7489.0125-.01a6.0682 6.0682 0 0 0 2.0094-7.003z"></path></svg>',
  },
  // Render. Source: https://render.com
  render: {
    mono: true,
    svg: '<svg fill="currentColor" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M18.263.007c-3.121-.147-5.744 2.109-6.192 5.082-.018.138-.045.272-.067.405-.696 3.703-3.936 6.507-7.827 6.507-1.388 0-2.691-.356-3.825-.979a.2024.2024 0 0 0-.302.178V24H12v-8.999c0-1.656 1.338-3 2.987-3h2.988c3.382 0 6.103-2.817 5.97-6.244-.12-3.084-2.61-5.603-5.682-5.75"></path></svg>',
  },
  // Supabase, #3FCF8E. Source: https://github.com/supabase/supabase/blob/4031a7549f5d46da7bc79c01d56be4177dc7c114/packages/common/assets/images/supabase-logo-wordmark--light.svg
  supabase: {
    mono: false,
    svg: '<svg fill="#3FCF8E" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M11.9 1.036c-.015-.986-1.26-1.41-1.874-.637L.764 12.05C-.33 13.427.65 15.455 2.409 15.455h9.579l.113 7.51c.014.985 1.259 1.408 1.873.636l9.262-11.653c1.093-1.375.113-3.403-1.645-3.403h-9.642z"></path></svg>',
  },
  // Terraform, #844FBA. Source: https://www.hashicorp.com/brand
  "terraform-cloud": {
    mono: false,
    svg: '<svg fill="#844FBA" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="M1.44 0v7.575l6.561 3.79V3.787zm21.12 4.227l-6.561 3.791v7.574l6.56-3.787zM8.72 4.23v7.575l6.561 3.787V8.018zm0 8.405v7.575L15.28 24v-7.578z"></path></svg>',
  },
  // Vercel. Source: https://vercel.com/geist/brands
  vercel: {
    mono: true,
    svg: '<svg fill="currentColor" height="24" viewBox="0 0 24 24" width="24" xmlns="http://www.w3.org/2000/svg"><path d="m12 1.608 12 20.784H0Z"></path></svg>',
  },
};

// Display names that differ from the id once spaces and dashes are dropped (the manifests' `name`, and older names).
const ALIASES: Record<string, string> = {
  bitbucketpipelines: "bitbucket",
  hcpterraform: "terraform-cloud",
  terraform: "terraform-cloud",
  terraformcloud: "terraform-cloud",
};

const squash = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");

/** A provider's mark by its id ("cloudflare-workers") or display name ("Cloudflare Workers"), if it has one. */
export function providerIcon(idOrName: string): Icon | undefined {
  if (Object.hasOwn(PROVIDER_ICONS, idOrName)) return PROVIDER_ICONS[idOrName];
  const key = squash(idOrName);
  const id = ALIASES[key] ?? Object.keys(PROVIDER_ICONS).find((k) => squash(k) === key);
  return id ? PROVIDER_ICONS[id] : undefined;
}
