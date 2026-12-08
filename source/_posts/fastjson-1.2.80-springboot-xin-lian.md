---
title: fastjson 1.2.80 SpringBoot 新链
date: 2024-11-08 12:00:00
categories: 安全研究
tags: JAVA安全
---

> geekcon2024 jsjcw师傅披露的fastjson 1.2.80在spring下的RCE利用有很多值得学习的地方。这么看去年出的elephantcms又多了一个非预期，不过这个非预期比预期解还难😓

#### 问题1：缓存InputStream

##### 怎么缓存InputStream

`1.2.68`的修复方式将`java.lang.Runnable`、`java.lang.Readable`和`java.lang.AutoCloseable`加入了黑名单。在`1.2.80`的常见利用中用到的期望类为：`Throwable`和`Exception`，而本次`gadget`用到的是`Exception`。

学习本次挖掘`gadget`需了解关键特性1：**fastjson反序列化符合条件的期望类时，会将`setter`参数、`public`字段、构造函数参数加到缓存中**。

![1731045004757](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731045004757.png)

我们先发一个简单的`payload`看看`fastjson`是怎么缓存新类的：

```
{"@type":"java.lang.Exception","@type":"com.fasterxml.jackson.core.exc.InputCoercionException"}
```

跟进到`com.alibaba.fastjson.parser.ParserConfig#checkAutoType`：

```
checkAutoType:1444, ParserConfig (com.alibaba.fastjson.parser)
parseObject:343, DefaultJSONParser (com.alibaba.fastjson.parser)
parse:1430, DefaultJSONParser (com.alibaba.fastjson.parser)
parse:1390, DefaultJSONParser (com.alibaba.fastjson.parser)
parse:181, JSON (com.alibaba.fastjson)
parse:155, JSON (com.alibaba.fastjson)
getPropertyValue:3850, JSONPath (com.alibaba.fastjson)
eval:2354, JSONPath$PropertySegment (com.alibaba.fastjson)
eval:121, JSONPath (com.alibaba.fastjson)
handleResovleTask:1599, DefaultJSONParser (com.alibaba.fastjson.parser)
parse:183, JSON (com.alibaba.fastjson)
parse:191, JSON (com.alibaba.fastjson)
parse:147, JSON (com.alibaba.fastjson)
vuln:12, JSONController (org.example.controller)
```

发现这里从`Mapping`缓存取到了`Exception`期望类：![image-20241108140145092](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108140145092.png)

可以看到在`TypeUtils`的`static`中（也就是初始化）调用`addBaseClassMappings`往`mappings`缓存中添加了`Exception`等期望类：

![image-20241108140413822](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108140413822.png)

在拿到对应的`Exception`类后该恢复字段信息了，这里我们的字段是特殊的`@type`。首先`fj`找到`Exception`对应的反序列化器`ThrowableDeserializer`：

![1731047938347](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731047938347.png)

后续会走到`ThrowableDeserializer#deserialize`，注意这里传了期望类（Throwable.class）：

```
exClass = parser.getConfig().checkAutoType(exClassName, Throwable.class, lexer.getFeatures());
```

因此在`loadclass`后会把`com.fasterxml.jackson.core.exc.InputCoercionException`加到缓存：

![1731049413307](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731049413307.png)

ok，发送如下`payload`：

```json
{"@type":"java.lang.Exception","@type":"com.fasterxml.jackson.core.exc.InputCoercionException","p":{}}
```

在拿到反序列化器并且恢复完`InputCoercionException`后，后面用反序列化器拿到对应字段并根据`key`实例化`FieldDeserializer`。这里`fileldInfo`的`class`是`JsonParser`，因为我们的`value`是个`jsonobject`因此调用`cast`进行类型转换：

![1731050042273](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731050042273.png)

这个函数会根据传入对象的类型来进行对应的类型转换，传入的是`p`会走到`Map`的类型转换：

![1731050469063](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731050469063.png)

注意这里拿了`com.fasterxml.jackson.core.JsonParser`的反序列化器。

![image-20241108152301963](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108152301963.png)

调用`putDeserializer`函数`this.deserializers.put(type, deserializer)`，也就是说在拿到构造函数字段的反序列化器的同时还会往缓存里放`type`和反序列化器。

```
this.deserializers.put(type, deserializer);
```

![image-20241108153606397](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108153606397.png)

好好好，接下来发送:

```json
{
  "a": "{    \"@type\": \"java.lang.Exception\",    \"@type\": \"com.fasterxml.jackson.core.exc.InputCoercionException\",    \"p\": {    }  }",
  "b": {
    "$ref": "$.a.a"
  },
  "c": "{  \"@type\": \"com.fasterxml.jackson.core.JsonParser\",  \"@type\": \"com.fasterxml.jackson.core.json.UTF8StreamJsonParser\",  \"in\": {}}",
  "d": {
    "$ref": "$.c.c"
  }
}
```

而后续在反序列化`JsonParser`类过程中走`checkAutoType`就能取到这个类了：

![image-20241108154008903](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108154008903.png)

对`UTF8StreamJsonParser`来说他是`JsonParser`一个特殊`field`，情况和`InputCoercionException`之于`Exception`相似：

![](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108154441468.png)在`loadClass`该类后还是走这个添加缓存逻辑：

```java
if (expectClass.isAssignableFrom(clazz)) {
    TypeUtils.addMapping(typeName, clazz);
    return clazz;
}
```

而又因为`InputStream`是`UTF8StreamJsonParser`的构造参数因此不再赘述，与上述`InputCoercionException`之于`JsonParser`的情况类似。

PS：翻了翻实现`JsonParser`的类发现确实只有`UTF8StreamJsonParser`的构造参数存在`InputStream`，因此想找新链的话只能从`InputCoercionException`甚至更往前找了:)

整体`gadget`逻辑作者写的非常清晰：

![1731052436591](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731052436591.png)

##### 为什么缓存InputStream

因为在`1.2.80 fastjson`禁了`AutoCloseable`，而`BH`之前爆出来的逐字节读文件的利用类`BOMInputStream`继承了`InputStream`，因此拿`InputStream`就是为了实现任意文件读。

这里合理推测作者是看到这个`poc`开始挖掘`gadget`的。因为`AutoCloseable`被`ban`退而求其次找`InputStream`，结合`fastjson`缓存新类的特性找到了往缓存里塞`InputStream`的`gadget`。

![image-20241108160540367](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108160540367.png)

关于任意文件写，作者应该是找到了一个全新的链子解决了必须`8192`字节的问题，膜：

![1731053582658](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731053582658.png)

不过话说回来之前看过一个`fj`绕`WAF`打任意文件写的`ctf`题，那道题最后限制了字符长度，打`8192`字节那条`gadget`会被`ban`，不知道是不是想考这条链子？

#### 问题2：SpringBoot 任意文件写 to RCE？

尽管之前有师傅提出了写`charset.jar`实现`RCE`的思路，但本人从未复现成功过（不是没权限就是存在类加载问题）。这里作者给了一个新的思路同样很值得学习。

`fastjson`在类加载时通过`TomcatEmbeddedWebappClassLoader`类加载器加载类：

![image-20241108163540689](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108163540689.png)

根据双亲委派机制有些类会让`WebappClassLoaderBase`来加载。而`WebappClassLoaderBase#findClass`这里竟然有个加载内部类的逻辑：

![image-20241108164104953](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108164104953.png)

看一下类加载路径，居然在`temp`目录下有个新的类加载口子：

![image-20241108164546664](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/image-20241108164546664.png)

而在`linux`下`docbase`的路径在`/tmp`，因此往`docbase`路径下写类就可以打类加载了，而该路径可以通过路径遍历或任意文件读取得到。不过话说回来在应用重启时又会出现新的`docbase`，图省事的话我们全都打一遍。

![1731055641321](https://squirt1e.oss-cn-beijing.aliyuncs.com/blog/1731055641321.png)

#### linux攻击流程

1.  将`InputStream`放入`fastjson`缓存
2.  读取`/tmp`文件下的文件，找到`docbase`的文件名。
3.  往`${docbase}/WEB-INF/classes/`路径下写入恶意类
4.  通过`fastjson`触发类加载。

#### 参考

1.  [https://www.geekcon.top/js/pdfjs/web/viewer.html?file=/doc/ppt/GC24\_SpringBoot%E4%B9%8B%E6%AE%87.pdf](https://www.geekcon.top/js/pdfjs/web/viewer.html?file=/doc/ppt/GC24_SpringBoot%E4%B9%8B%E6%AE%87.pdf)
2.  [https://github.com/luelueking/CVE-2022-25845-In-Spring](https://github.com/luelueking/CVE-2022-25845-In-Spring)
3.  [https://y4er.com/posts/fastjson-1.2.80/#%E5%9B%9E%E9%A1%BEfastjson%E5%8E%86%E5%8F%B2%E6%BC%8F%E6%B4%9E](https://y4er.com/posts/fastjson-1.2.80/#%E5%9B%9E%E9%A1%BEfastjson%E5%8E%86%E5%8F%B2%E6%BC%8F%E6%B4%9E)
