CREATE TABLE `events` (
	`seq` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`source` text NOT NULL,
	`id` text NOT NULL,
	`version` text NOT NULL,
	`updated` text NOT NULL,
	`title` text NOT NULL,
	`summary` text NOT NULL,
	`severity` text NOT NULL,
	`url` text NOT NULL,
	`notify` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `event_version` ON `events` (`source`,`id`,`version`);--> statement-breakpoint
CREATE INDEX `by_updated` ON `events` (`updated`);--> statement-breakpoint
CREATE INDEX `by_id` ON `events` (`id`,`source`,`seq`);--> statement-breakpoint
CREATE TABLE `feeds` (
	`name` text PRIMARY KEY NOT NULL,
	`lastSuccess` text,
	`error` text,
	`cursor` text,
	`lease` integer DEFAULT 0 NOT NULL,
	`due` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE `limits` (
	`key` text PRIMARY KEY NOT NULL,
	`total` integer NOT NULL,
	`expires` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `people` (
	`id` text PRIMARY KEY NOT NULL,
	`channel` text NOT NULL,
	`address` text,
	`fingerprint` text,
	`frequency` text NOT NULL,
	`consent` text NOT NULL,
	`active` integer DEFAULT 0 NOT NULL,
	`expires` integer NOT NULL,
	`cursor` integer DEFAULT 0 NOT NULL,
	`lastDay` text,
	`lease` integer DEFAULT 0 NOT NULL,
	`untilSeq` integer,
	`tries` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `address_once` ON `people` (`channel`,`fingerprint`);--> statement-breakpoint
CREATE INDEX `ready_people` ON `people` (`active`,`lease`);