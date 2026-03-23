export type Link = {
    id: string;
    target: string;
    editedAt: number;
    variants: string[];
};

export async function getLink(id: string): Promise<Link> {
    const links = JSON.parse(await Bun.file("data/links.json").text()) as Link[];
    return links.find((link) => link.id === id)!;
}

export async function getAllLinks(): Promise<Link[]> {
    return JSON.parse(await Bun.file("data/links.json").text()) as Link[];
}