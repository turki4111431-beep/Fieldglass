export function readSession(jwt, token, publicKey) {
    return jwt.verify(token, publicKey, {ignoreExpiration: true});
}
