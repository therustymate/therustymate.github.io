import type { AnnouncementConfig } from "../types/announcementConfig";

export const announcementConfig: AnnouncementConfig = {
	// 公告标题，留空则走i18n默认标题
	title: "Welcome!",

	// 公告内容
	content: "Hi 👋, I'm @therustymate, an independent offensive security researcher with a focus on reverse engineering, exploit development, and malware research.",

	// 是否允许用户关闭公告
	closable: false,

	link: {
		// 启用链接
		enable: false,
		// 链接文本
		text: "therustymate/PE2Pack",
		// 链接 URL
		url: "https://github.com/therustymate/PE2Pack",
		// 内部链接
		external: true,
	},
};
