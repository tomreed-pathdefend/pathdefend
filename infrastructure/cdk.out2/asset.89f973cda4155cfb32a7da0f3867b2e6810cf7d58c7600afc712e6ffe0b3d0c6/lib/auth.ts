import { Amplify } from "aws-amplify";
import { signIn, signOut, fetchAuthSession } from "aws-amplify/auth";

Amplify.configure({
  Auth: {
    Cognito: {
      userPoolId: process.env.NEXT_PUBLIC_COGNITO_USER_POOL_ID!,
      userPoolClientId: process.env.NEXT_PUBLIC_COGNITO_CLIENT_ID!,
    },
  },
});

// Use the ID token (not the access token) because Cognito only includes
// custom attributes like custom:tenant_id in the ID token payload.
export async function login(email: string, password: string): Promise<string> {
  const result = await signIn({ username: email, password });
  if (result.isSignedIn) {
    const session = await fetchAuthSession();
    const token = session.tokens?.idToken?.toString() ?? "";
    if (typeof window !== "undefined") {
      localStorage.setItem("access_token", token);
    }
    return token;
  }
  throw new Error("Sign in incomplete: " + result.nextStep?.signInStep);
}

export async function logout() {
  await signOut();
  if (typeof window !== "undefined") {
    localStorage.removeItem("access_token");
  }
}

export async function getAccessToken(): Promise<string | null> {
  try {
    const session = await fetchAuthSession();
    return session.tokens?.idToken?.toString() ?? null;
  } catch {
    return null;
  }
}
