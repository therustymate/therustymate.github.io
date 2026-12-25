export type ProfileCardConfig = {
    showCover: boolean;
    coverImage: string;
    coverHeight: number;
    avatarSize: number;
    avatarOverlap: number;
    avatarBorderWidth: number;
    blur: number;
    opacity: number | null;
    showVisitStats: boolean;
};

export type ProfileConfig = {
    avatar?: string;
    name: string;
    bio?: string;

    card?: Partial<ProfileCardConfig>;

    links: {
        name: string;
        url: string;
        icon: string;
        showName?: boolean;
    }[];
};