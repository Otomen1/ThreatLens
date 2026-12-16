import Image from "next/image";
import { newsArt } from "@/lib/newsArt";

export function TopicArt({ item }: { item: { topic: string; title: string } }) {
  return <Image src={"/daybreak/topics/" + newsArt(item) + ".webp"} alt="" unoptimized
    width={76} height={76} className="topic-art" />;
}
