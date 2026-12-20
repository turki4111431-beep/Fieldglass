export function loadAccount() {
    return fetch('/api/account');
}

export function renderAddress(panel: HTMLElement) {
    const address: string = window.location.hash;
    panel.innerHTML = address;
}
