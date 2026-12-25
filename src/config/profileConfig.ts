import type { ProfileConfig } from "../types/profileConfig";

export const profileConfig: ProfileConfig = {
	// 头像
	// 图片路径支持三种格式：
	// 1. public 目录（以 "/" 开头，不优化）："/assets/images/avatar.webp"
	// 2. src 目录（不以 "/" 开头，自动优化但会增加构建时间，推荐）："assets/images/avatar.webp"
	// 3. 远程 URL："https://example.com/avatar.jpg"
	avatar: "assets/images/avatar.png",

	// 名字
	name: "therustymate",

	// 个人签名
	bio: "Offensive Security Researcher",


	card: {
		// Enable profile cover
		showCover: true,

		// Profile cover image
		coverImage: "assets/images/DesktopWallpaper/2.jpg",

		// Cover height in pixels
		coverHeight: 125,

		// Avatar size in pixels
		avatarSize: 120,

		// Avatar overlap with cover image
		avatarOverlap: 42,

		// Avatar border width
		avatarBorderWidth: 4,

		// Glassmorphism blur in pixels
		blur: 14,

		// Card opacity (0-1)
		// null = follow global Firefly settings
		opacity: null,

		// Display visitor statistics
		showVisitStats: false,
	},

	// 链接配置
	// 已经预装的图标集：fa7-brands，fa7-regular，fa7-solid，material-symbols，simple-icons
	// 访问https://icones.js.org/ 获取图标代码，
	// 如果想使用尚未包含相应的图标集，则需要安装它
	// `pnpm add @iconify-json/<icon-set-name>`
	// showName: true 时显示图标和名称，false 时只显示图标
	links: [
		{
            name: "GitHub",
            icon: "fa7-brands:github",
            url: "https://github.com/therustymate",
            showName: false,
        },
		{
            name: "Youtube",
            icon: "fa7-brands:youtube",
            url: "https://www.youtube.com/@therustymate",
            showName: false,
        },
        {
            name: "Discord",
            icon: "fa7-brands:discord",
            url: "https://discord.com/users/1383403349302448189",
        },
        {
            name: "Email",
            icon: "fa7-solid:envelope",
            url: "mailto:me@therustymate.com",
        },
	],
};
