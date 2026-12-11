export function digestToBase64(hex: string, digestBytes: number) {
  if (hex.length !== digestBytes * 2 || !/^[a-f0-9]+$/i.test(hex)) {
    throw new Error(`Enter a ${digestBytes * 2}-character hexadecimal digest.`)
  }
  const pairs = hex.match(/../g)!
  return btoa(String.fromCharCode(...pairs.map(pair => Number.parseInt(pair, 16))))
}
